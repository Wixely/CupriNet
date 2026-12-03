using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Concordance;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Vessel;

namespace CupriNet.Courier;

/// <summary>
/// Socket-free broker client. Each connection creates a fresh identity, independent of the identity used
/// for the direct peer session. An application must approve metadata exposure before transport creation.
/// </summary>
public sealed class CourierClient : IAsyncDisposable
{
    private readonly NoiseVessel _vessel;
    private readonly ICryptoSuite _suite;
    private readonly byte _difficulty;
    private int _used;

    private CourierClient(NoiseVessel vessel, ICryptoSuite suite, byte difficulty)
        => (_vessel, _suite, _difficulty) = (vessel, suite, difficulty);

    /// <summary>Checks relay consent before opening any transport, then pins the broker's identity.</summary>
    public static async Task<CourierClient> ConnectAsync(
        Func<CancellationToken, Task<IVessel>> connect, Sigil expectedBroker, Concordium network, ICryptoSuite suite,
        Func<Sigil, Task<bool>> approveRelay, CancellationToken cancellationToken = default, Marks.ConjunctionPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(connect);
        ArgumentNullException.ThrowIfNull(approveRelay);
        if (!await approveRelay(expectedBroker).ConfigureAwait(false))
            throw new InvalidOperationException("The Courier broker was not approved.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        var raw = await connect(timeout.Token).ConfigureAwait(false);
        NoiseVessel? noise = null;
        try
        {
            await Toll.SolveAsync(raw, timeout.Token).ConfigureAwait(false);
            var paired = await NoiseConjunction.InitiateAsync(raw, NodeIdentity.Generate(suite), network, suite,
                expectedPeer: expectedBroker, cancellationToken: timeout.Token, target: expectedBroker, policy: policy).ConfigureAwait(false);
            noise = paired.Vessel;
            // A Courier session is a session kind on the node's ordinary endpoint. Naming the broker as the target
            // is what lets an endpoint that also hosts Shrines answer as the node rather than as one of them.
            await noise.SendAsync(CourierProtocol.Stream, new[] { CourierBroker.SessionKind }, timeout.Token).ConfigureAwait(false);
            var hello = await CourierBroker.Receive(noise, timeout.Token).ConfigureAwait(false);
            if (hello.Verb != CourierVerb.Hello) throw new CodexFormatException("Expected Courier capabilities.");
            return new(noise, suite, hello.Difficulty);
        }
        catch
        {
            if (noise is not null) await noise.DisposeAsync().ConfigureAwait(false);
            else await raw.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Creates a per-connection reservation key. Share its handle only through the peer's invitation.</summary>
    public async Task<CourierReservation> ReserveAsync(CancellationToken cancellationToken = default)
    {
        UseOnce();
        var key = _suite.GenerateSeal();
        var handle = CourierProtocol.Handle(key.PublicKey);
        var signature = _suite.CreateSigner(key.PrivateKey).Sign(CourierProtocol.ReservationSubject(_vessel.HandshakeHash.Span, handle));
        var subject = CourierProtocol.ReserveTributeSubject(_vessel.HandshakeHash.Span, handle);
        var tribute = _difficulty == 0 ? [] : await Task.Run(() => Tribute.Solve(subject, _difficulty, cancellationToken), cancellationToken).ConfigureAwait(false);
        await CourierBroker.Send(_vessel, new(CourierVerb.Reserve, Handle: handle, Key: key.PublicKey, Signature: signature, Tribute: tribute), cancellationToken).ConfigureAwait(false);
        var ack = await CourierBroker.Receive(_vessel, cancellationToken).ConfigureAwait(false);
        if (ack.Verb != CourierVerb.Reserved || ack.Status != CourierStatus.Ok)
            throw new InvalidOperationException("Courier reservation was refused.");
        return new(_vessel, handle);
    }

    /// <summary>Exchanges one gathered offer for an answer. The caller authenticates the resulting direct session separately.</summary>
    public async Task<CourierDescription?> RequestAsync(byte[] handle, CourierDescription offer, CancellationToken cancellationToken = default)
    {
        UseOnce();
        var subject = CourierProtocol.RequestSubject(_vessel.HandshakeHash.Span, handle, offer);
        var tribute = _difficulty == 0 ? [] : await Task.Run(() => Tribute.Solve(subject, _difficulty, cancellationToken), cancellationToken).ConfigureAwait(false);
        await CourierBroker.Send(_vessel, new(CourierVerb.Request, Handle: handle, Description: offer, Tribute: tribute), cancellationToken).ConfigureAwait(false);
        var answer = await CourierBroker.Receive(_vessel, cancellationToken).ConfigureAwait(false);
        if (answer.Verb != CourierVerb.Result) throw new CodexFormatException("Expected Courier result.");
        return answer.Status == CourierStatus.Ok ? answer.Description : null;
    }

    private void UseOnce()
    {
        if (Interlocked.Exchange(ref _used, 1) != 0)
            throw new InvalidOperationException("A Courier connection has one role.");
    }

    public ValueTask DisposeAsync() => _vessel.DisposeAsync();
}

/// <summary>A pending offer. Answering consents to this direct connection; a null answer rejects it.</summary>
public sealed record CourierRequest(byte[] Attempt, CourierDescription Offer);

/// <summary>A live reservation; one reader drains offers while a separate task sends keepalives.</summary>
public sealed class CourierReservation : IAsyncDisposable
{
    private readonly NoiseVessel _vessel;
    private readonly byte[] _handle;
    internal CourierReservation(NoiseVessel vessel, byte[] handle) => (_vessel, _handle) = (vessel, handle);
    public byte[] Handle => (byte[])_handle.Clone();

    public async Task<CourierRequest> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        var frame = await CourierBroker.Receive(_vessel, cancellationToken).ConfigureAwait(false);
        if (frame.Verb != CourierVerb.Notify) throw new CodexFormatException("Expected a Courier offer.");
        return new(frame.Attempt!, frame.Description!);
    }

    public ValueTask AnswerAsync(CourierRequest request, CourierDescription? answer, CancellationToken cancellationToken = default)
        => CourierBroker.Send(_vessel, new(CourierVerb.Answer, Attempt: request.Attempt, Description: answer,
            Status: answer is null ? CourierStatus.Refused : CourierStatus.Ok), cancellationToken);

    public async Task KeepAliveAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
            await CourierBroker.Send(_vessel, new(CourierVerb.KeepAlive), cancellationToken).ConfigureAwait(false);
        }
    }

    public ValueTask DisposeAsync() => _vessel.DisposeAsync();
}
