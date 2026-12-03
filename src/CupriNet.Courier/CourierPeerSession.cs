using System.Security.Cryptography;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Arcanum;
using CupriNet.Codex;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Marks;
using CupriNet.Rites;
using CupriNet.Vessel;

namespace CupriNet.Courier;

/// <summary>A direct, authenticated Arcanum session, independent of the broker and overlay node.</summary>
public sealed class CourierPeerSession : IAsyncDisposable
{
    /// <summary>
    /// What a message ceiling must leave over a Conduit payload: the author's Seal public key and signature, which
    /// are most of it, then the Veil's overhead, the transport's tag and the framing.
    /// </summary>
    public const int FramingReserve = 8192;

    private readonly VesselMux _mux;
    private CourierPeerSession(NoiseConjunctionResult peer, Consecration keys, NodeIdentity identity, ICryptoSuite suite, bool initiator, int maximumPayload)
    {
        PeerSigil = peer.PeerSigil;
        _mux = new(peer.Vessel, ownsVessel: true);
        Conduits = new(_mux.Stream(ConduitSession.DataStream), keys.SessionKey, suite,
            initiator ? VeilRole.Initiator : VeilRole.Responder, new(identity.Seal.PublicKey, identity.Seal.PrivateKey), requireAuthor: true,
            maxPayloadBytes: maximumPayload);
    }

    public Sigil PeerSigil { get; }
    public ConduitSession Conduits { get; }

    /// <summary>
    /// Joins the session an invitation describes. <paramref name="network"/> is the Concordium the application
    /// expects: an invitation for any other is refused, so a link cannot move a client onto a network it did not choose.
    /// </summary>
    public static async Task<CourierPeerSession> JoinAsync(IVessel vessel, NodeIdentity identity, CourierInvitation invitation,
        Concordium network, byte[] localFingerprint, byte[] remoteFingerprint, ICryptoSuite suite,
        CancellationToken cancellationToken = default)
    {
        Watchword channel;
        try { channel = invitation.Validate(network, suite, DateTimeOffset.UtcNow); }
        catch { await vessel.DisposeAsync().ConfigureAwait(false); throw; }
        return await Open(vessel, identity, channel, network, suite, true, invitation.PeerSigil,
            localFingerprint, remoteFingerprint, cancellationToken).ConfigureAwait(false);
    }

    public static Task<CourierPeerSession> AcceptAsync(IVessel vessel, NodeIdentity identity, Watchword channel, Concordium network,
        byte[] localFingerprint, byte[] remoteFingerprint, ICryptoSuite suite, CancellationToken cancellationToken = default)
        => Open(vessel, identity, channel, network, suite, false, null, localFingerprint, remoteFingerprint, cancellationToken);

    private static async Task<CourierPeerSession> Open(IVessel vessel, NodeIdentity identity, Watchword channel, Concordium network,
        ICryptoSuite suite, bool initiator, Sigil? expected, byte[] localFingerprint, byte[] remoteFingerprint, CancellationToken ct)
    {
        NoiseVessel? noise = null;
        try
        {
            if (localFingerprint.Length != 32 || remoteFingerprint.Length != 32)
                throw new ArgumentException("A direct session requires both SHA-256 DTLS fingerprints.");
            var messageLimit = vessel is IMessageSizeLimited { MaxMessageBytes: > 0 } sized ? sized.MaxMessageBytes : 262144;
            if (messageLimit <= FramingReserve) throw new IOException("The direct message limit leaves no room for authenticated content.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            if (initiator) await Toll.SolveAsync(vessel, timeout.Token).ConfigureAwait(false);
            else await Toll.IssueAndVerifyAsync(vessel, Toll.NewSecret(), vessel.RemoteEndPoint, DateTimeOffset.UtcNow, timeout.Token).ConfigureAwait(false);
            var peer = initiator
                ? await NoiseConjunction.InitiateAsync(vessel, identity, network, suite, expectedPeer: expected, cancellationToken: timeout.Token).ConfigureAwait(false)
                : await NoiseConjunction.AcceptAsync(vessel, identity, network, suite, timeout.Token).ConfigureAwait(false);
            noise = peer.Vessel;
            // Bind authentication to this DTLS connection. A broker splicing two pipes gets different bindings.
            var w = new CodexWriter();
            w.WriteString("cuprinet/courier/dtls-binding/v1");
            w.WriteBytes(initiator ? localFingerprint : remoteFingerprint);
            w.WriteBytes(initiator ? remoteFingerprint : localFingerprint);
            var binding = ShortDigest.Of(w.ToArray());
            var version = checked((byte)CupriMarks.Supported(CupriMarks.CourierPeer).Max);
            var hello = new CodexWriter(); hello.WriteByte(version); hello.WriteBytes(binding); hello.WriteUInt32((uint)messageLimit);
            await noise.SendAsync(6, hello.ToArray(), timeout.Token).ConfigureAwait(false);
            var their = await noise.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            if (their is null || their.Value.StreamId != 6)
                throw new NoiseConjunctionException("The direct peer sent an invalid session binding.");
            var reader = new CodexReader(their.Value.Payload);
            var ordinal = reader.ReadByte(); var peerBinding = reader.ReadBytes(); var peerLimit = reader.ReadUInt32();
            if (!CupriMarks.Accepts(CupriMarks.CourierPeer, ordinal) || !reader.End || peerLimit <= FramingReserve
                || !CryptographicOperations.FixedTimeEquals(peerBinding, binding))
                throw new NoiseConjunctionException("The direct session is bound to another DTLS connection.");
            var payloadLimit = (int)Math.Min(ConduitCodec.MaxPayloadBytes, Math.Min((uint)messageLimit, peerLimit) - FramingReserve);
            var keys = ArcanumKeys.Derive(channel, suite);
            var consecration = initiator
                ? await ConsecrationHandshake.InitiateAsync(noise, keys, identity.Sigil, peer.PeerSigil, DateTimeOffset.UtcNow, suite, cancellationToken: timeout.Token).ConfigureAwait(false)
                : await ConsecrationHandshake.AcceptAsync(noise, keys, identity.Sigil, peer.PeerSigil, DateTimeOffset.UtcNow, suite, cancellationToken: timeout.Token).ConfigureAwait(false);
            return new(peer, consecration, identity, suite, initiator, payloadLimit);
        }
        catch
        {
            if (noise is null) await vessel.DisposeAsync().ConfigureAwait(false);
            else await noise.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public ValueTask DisposeAsync() => _mux.DisposeAsync();
}
