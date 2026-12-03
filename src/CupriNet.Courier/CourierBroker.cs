using System.Net;
using System.Security.Cryptography;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Concordance;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Vessel;

namespace CupriNet.Courier;

public sealed record CourierBrokerOptions
{
    public int MaxConnections { get; init; } = 128;
    public int MaxConnectionsPerAddress { get; init; } = 8;
    public int MaxReservations { get; init; } = 64;
    public int MaxPendingPerReservation { get; init; } = 4;
    public int RequiredTributeDifficulty { get; init; } = 16;
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan ReservationIdleTimeout { get; init; } = TimeSpan.FromSeconds(90);

    /// <summary>Whether a caller limited to the classical handshake (Conjunction v2) is accepted. Null accepts one.</summary>
    public Marks.ConjunctionPolicy? ConjunctionPolicy { get; init; }

    internal void Validate()
    {
        if (MaxConnections < 1 || MaxConnectionsPerAddress < 1 || MaxReservations < 1
            || MaxPendingPerReservation < 1 || RequiredTributeDifficulty is < 0 or > 24
            || RequestTimeout <= TimeSpan.Zero || ReservationIdleTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(CourierBrokerOptions));
    }
}

/// <summary>
/// Coordinates a finite offer/answer exchange. Each caller uses a throwaway Noise identity; the broker
/// stores only live reservations and bounded connection metadata, and exposes no application-data relay.
/// The host supplies the endpoint, address fence and lifetime. This class binds no sockets.
///
/// <para>A Courier session is a session kind, like a Ferryman one: after the Conjunction the caller declares
/// <see cref="SessionKind"/>. A node that has already run the Conjunction and read that marker hands the vessel to
/// <see cref="ServeAsync"/>; a host with only a raw transport uses <see cref="AcceptAsync"/>, which does both.</para>
/// </summary>
public sealed class CourierBroker
{
    /// <summary>The session-kind marker a caller sends, alone in one frame, right after the Conjunction.</summary>
    public const byte SessionKind = 6;

    private readonly CourierBrokerOptions _options;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, int> _sources = new();
    private readonly Dictionary<string, Reservation> _reservations = new();
    private readonly byte[] _tollSecret = RandomNumberGenerator.GetBytes(32);
    private int _connections;

    public CourierBroker(CourierBrokerOptions? options = null)
    {
        _options = options ?? new();
        _options.Validate();
    }

    public int ConnectionCount { get { lock (_gate) return _connections; } }
    public int ReservationCount { get { lock (_gate) return _reservations.Count; } }

    /// <summary>
    /// Serves a caller from a raw transport: admission, the Toll, the Conjunction and the session-kind marker, then
    /// the exchange. Owns and closes the incoming vessel, including when admission or authentication fails.
    /// </summary>
    public async Task AcceptAsync(IVessel incoming, NodeIdentity identity, Concordium network, ICryptoSuite suite,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incoming);
        var source = Source(incoming.RemoteEndPoint);
        // Admission comes before any Toll or handshake work.
        if (!TryAdmit(source))
        {
            await incoming.DisposeAsync().ConfigureAwait(false);
            return;
        }

        NoiseVessel? noise = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.RequestTimeout);
            await Toll.IssueAndVerifyAsync(incoming, _tollSecret, incoming.RemoteEndPoint, DateTimeOffset.UtcNow, timeout.Token).ConfigureAwait(false);
            var paired = await NoiseConjunction.AcceptAsync(incoming, identity, network, suite, timeout.Token, _options.ConjunctionPolicy).ConfigureAwait(false);
            noise = paired.Vessel;
            var kind = await noise.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            if (kind is not { StreamId: CourierProtocol.Stream, Payload: [SessionKind] })
                throw new CodexFormatException("Expected a Courier session.");
            await Exchange(noise, suite, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsCallerFailure(ex))
        {
            // A failed caller owns no state after the finally block.
        }
        finally
        {
            Release(source);
            if (noise is not null) await noise.DisposeAsync().ConfigureAwait(false);
            else await incoming.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Serves a caller whose Conjunction is complete and whose session-kind marker has been read as
    /// <see cref="SessionKind"/>. Owns and closes the vessel. The connection and per-source limits apply here, after
    /// the handshake: whatever admitted the transport is the host's own Ward.
    /// </summary>
    public async Task ServeAsync(NoiseVessel vessel, ICryptoSuite suite, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vessel);
        var source = Source(vessel.RemoteEndPoint);
        if (!TryAdmit(source))
        {
            await vessel.DisposeAsync().ConfigureAwait(false);
            return;
        }

        try
        {
            await Exchange(vessel, suite, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsCallerFailure(ex))
        {
        }
        finally
        {
            Release(source);
            await vessel.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task Exchange(NoiseVessel noise, ICryptoSuite suite, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.RequestTimeout);
        await Send(noise, new(CourierVerb.Hello, Difficulty: (byte)_options.RequiredTributeDifficulty), timeout.Token).ConfigureAwait(false);
        var first = await Receive(noise, timeout.Token).ConfigureAwait(false);
        if (first.Verb == CourierVerb.Reserve)
            await Reserve(noise, first, suite, cancellationToken).ConfigureAwait(false);
        else if (first.Verb == CourierVerb.Request)
            await Request(noise, first, timeout.Token).ConfigureAwait(false);
        else throw new CodexFormatException("Expected a Courier reservation or request.");
    }

    private bool TryAdmit(string source)
    {
        lock (_gate)
        {
            if (_connections >= _options.MaxConnections
                || _sources.GetValueOrDefault(source) >= _options.MaxConnectionsPerAddress)
                return false;
            _connections++;
            _sources[source] = _sources.GetValueOrDefault(source) + 1;
            return true;
        }
    }

    private void Release(string source)
    {
        lock (_gate)
        {
            _connections--;
            if (--_sources[source] == 0) _sources.Remove(source);
        }
    }

    private static bool IsCallerFailure(Exception ex)
        => ex is OperationCanceledException or IOException or CodexFormatException
            or Noise.NoiseException or NoiseConjunctionException or ConjunctionException or ObjectDisposedException;

    private async Task Reserve(NoiseVessel vessel, CourierFrame frame, ICryptoSuite suite, CancellationToken ct)
    {
        var handle = frame.Handle!;
        // Holding a slot costs work, as asking for one does: without it a few addresses could hold every reservation.
        var paid = _options.RequiredTributeDifficulty == 0
            || Tribute.Verify(CourierProtocol.ReserveTributeSubject(vessel.HandshakeHash.Span, handle), frame.Tribute!, _options.RequiredTributeDifficulty);
        var valid = paid
            && CryptographicOperations.FixedTimeEquals(CourierProtocol.Handle(frame.Key!), handle)
            && suite.Verifier.Verify(CourierProtocol.ReservationSubject(vessel.HandshakeHash.Span, handle), frame.Signature!, frame.Key!);
        var key = Convert.ToHexStringLower(handle);
        var reservation = new Reservation(vessel);
        var admitted = false;
        lock (_gate)
        {
            // A live handle has one owner connection; a reconnect waits for the old connection to expire.
            if (valid && _reservations.Count < _options.MaxReservations && !_reservations.ContainsKey(key))
            {
                _reservations.Add(key, reservation);
                admitted = true;
            }
        }
        try
        {
            using var acknowledgement = CancellationTokenSource.CreateLinkedTokenSource(ct);
            acknowledgement.CancelAfter(_options.RequestTimeout);
            await Send(vessel, new(CourierVerb.Reserved, Status: admitted ? CourierStatus.Ok : CourierStatus.Refused), acknowledgement.Token).ConfigureAwait(false);
            if (!admitted) return;
            while (true)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idle.CancelAfter(_options.ReservationIdleTimeout);
                var next = await Receive(vessel, idle.Token).ConfigureAwait(false);
                if (next.Verb == CourierVerb.KeepAlive) continue;
                if (next.Verb != CourierVerb.Answer)
                    throw new CodexFormatException("Unexpected frame on a reserved Courier connection.");
                lock (_gate)
                {
                    // A requester may have cancelled while its target was gathering ICE.
                    if (reservation.Pending.TryGetValue(Convert.ToHexStringLower(next.Attempt!), out var pending))
                        pending.TrySetResult(next);
                }
            }
        }
        finally
        {
            if (admitted)
            {
                lock (_gate)
                {
                    _reservations.Remove(key);
                    foreach (var pending in reservation.Pending.Values)
                        pending.TrySetResult(new(CourierVerb.Answer, Status: CourierStatus.Unavailable));
                }
            }
        }
    }

    private async Task Request(NoiseVessel vessel, CourierFrame frame, CancellationToken ct)
    {
        if (_options.RequiredTributeDifficulty != 0
            && !Tribute.Verify(CourierProtocol.RequestSubject(vessel.HandshakeHash.Span, frame.Handle!, frame.Description!),
                frame.Tribute!, _options.RequiredTributeDifficulty))
        {
            await Send(vessel, new(CourierVerb.Result, Status: CourierStatus.Refused), ct).ConfigureAwait(false);
            return;
        }
        var attempt = RandomNumberGenerator.GetBytes(CourierProtocol.AttemptSize);
        var attemptKey = Convert.ToHexStringLower(attempt);
        var completion = new TaskCompletionSource<CourierFrame>(TaskCreationOptions.RunContinuationsAsynchronously);
        Reservation? reservation;
        lock (_gate)
        {
            if (_reservations.TryGetValue(Convert.ToHexStringLower(frame.Handle!), out reservation))
            {
                if (reservation.Pending.Count >= _options.MaxPendingPerReservation) reservation = null;
                else reservation.Pending.Add(attemptKey, completion);
            }
        }
        if (reservation is null)
        {
            await Send(vessel, new(CourierVerb.Result, Status: CourierStatus.Unavailable), ct).ConfigureAwait(false);
            return;
        }
        try
        {
            await Send(reservation.Vessel, new(CourierVerb.Notify, Attempt: attempt, Description: frame.Description), ct).ConfigureAwait(false);
            // Detect a requester going away while the target considers its offer.
            using var waiting = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var closed = Receive(vessel, waiting.Token);
            try
            {
                var answered = completion.Task.WaitAsync(ct);
                var winner = await Task.WhenAny(closed, answered).ConfigureAwait(false);
                if (winner == closed)
                {
                    await closed.ConfigureAwait(false);
                    throw new CodexFormatException("Requester sent more than one offer.");
                }
                var answer = await answered.ConfigureAwait(false);
                await Send(vessel, answer with { Verb = CourierVerb.Result, Attempt = null }, ct).ConfigureAwait(false);
            }
            finally
            {
                await waiting.CancelAsync().ConfigureAwait(false);
                try { await closed.ConfigureAwait(false); }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or CodexFormatException) { }
            }
        }
        finally
        {
            lock (_gate) reservation.Pending.Remove(attemptKey);
        }
    }

    private sealed class Reservation(NoiseVessel vessel)
    {
        public NoiseVessel Vessel { get; } = vessel;
        public Dictionary<string, TaskCompletionSource<CourierFrame>> Pending { get; } = new();
    }

    internal static async Task<CourierFrame> Receive(NoiseVessel vessel, CancellationToken ct)
    {
        var frame = await vessel.ReceiveAsync(ct).ConfigureAwait(false);
        if (frame is null) throw new EndOfStreamException("Courier connection closed.");
        if (frame.Value.StreamId != CourierProtocol.Stream) throw new CodexFormatException("Unexpected Courier stream.");
        return CourierProtocol.Decode(frame.Value.Payload);
    }

    internal static ValueTask Send(NoiseVessel vessel, CourierFrame frame, CancellationToken ct)
        => vessel.SendAsync(CourierProtocol.Stream, CourierProtocol.Encode(frame), ct);

    private static string Source(EndPoint? endpoint)
    {
        if (endpoint is not IPEndPoint ip) return "unknown";
        var address = ip.Address.IsIPv4MappedToIPv6 ? ip.Address.MapToIPv4() : ip.Address;
        var bytes = address.GetAddressBytes();
        return bytes.Length == 16 ? Convert.ToHexStringLower(bytes.AsSpan(0, 8)) : address.ToString();
    }
}
