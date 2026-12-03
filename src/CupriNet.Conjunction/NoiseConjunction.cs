using CupriMark;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Core;
using CupriNet.Marks;
using CupriNet.Noise;
using CupriNet.Vessel;

namespace CupriNet.Conjunction;

/// <summary>Thrown when a Noise-based transport handshake fails.</summary>
public sealed class NoiseConjunctionException(string message) : Exception(message);

/// <summary>
/// The result of a Noise transport handshake: an encrypting vessel, the authenticated peer identity, and
/// the CupriMark-negotiated Conjunction protocol version (the highest both peers speak).
/// </summary>
public sealed record NoiseConjunctionResult(NoiseVessel Vessel, Sigil PeerSigil, byte[] PeerSealPublicKey, ushort ConjunctionVersion);

/// <summary>
/// Establishes a forward-secure, mutually-authenticated transport with a peer. A handshake negotiates an encrypted
/// session; then each side proves its long-term identity by signing the handshake hash with its Ed25519 Seal.
/// Because the hash covers the whole transcript, that signature ties the node's Sigil to this specific session — a
/// relay/MITM cannot transplant it. The returned <see cref="NoiseVessel"/> encrypts all subsequent frames, so every
/// layer above (Consecration, the rites) rides an encrypted transport.
///
/// <para>Two handshakes are spoken. Conjunction v3 is an ephemeral ML-KEM-1024 exchange
/// (<see cref="NoiseKemHandshakeState"/>); v2 is Noise_XX over X25519. An initiator offers both in its first
/// message unless it requires v3, and a responder that speaks v3 always takes it, so two nodes that both speak v3
/// never settle for v2. Whether a peer limited to v2 is let in at all is the node's <see cref="ConjunctionPolicy"/>:
/// v3 is a security bump, and v2 stays acceptable only through that policy's bridge.</para>
/// </summary>
public static class NoiseConjunction
{
    private const ushort HandshakeStream = 0;

    private const ushort ClassicalOrdinal = ConjunctionPolicy.ClassicalOrdinal;
    private const ushort PostQuantumOrdinal = ConjunctionPolicy.PostQuantumOrdinal;

    /// <summary>The first Noise_XX message with no payload: one X25519 key.</summary>
    private const int ClassicalFirstMessageLength = 32;

    /// <summary>The second Noise_XX message with no payload. No ML-KEM message is this short.</summary>
    private const int ClassicalSecondMessageLength = 96;

    /// <summary>The binding format of the buried Conjunction v1, recognised only to say so plainly.</summary>
    private const byte RetiredBindingVersion = 1;

    /// <summary>
    /// What the identity binding signs begins with this. The Seal signs other things too — links, overlay
    /// records, channel advertisements — and a label keeps a signature made here from ever being one of those.
    /// The label names the Conjunction that ran, so a binding made under one is never valid under the other.
    /// </summary>
    private static ReadOnlySpan<byte> BindingLabel(ushort ordinal)
        => ordinal == PostQuantumOrdinal ? "cuprinet/conjunction/binding/v3"u8 : "cuprinet/conjunction/binding/v2"u8;

    /// <summary>
    /// Marks a responder message that is a refusal rather than a binding. Distinct from every valid
    /// <see cref="BindingVersion"/>, so an initiator reads a typed reason instead of a parse failure.
    /// </summary>
    private const byte RefusalMarker = 0xFF;

    private const string ShrineTargetInfo = "cuprinet:shrine-target:v1";

    /// <summary>
    /// The blinded name of the Shrine an initiator is asking for: HKDF over the target's <see cref="Sigil"/>, salted
    /// with this session's Noise handshake hash.
    ///
    /// <para>Blinded rather than sent plainly for two reasons. A host that does <em>not</em> serve the requested site
    /// learns only "not one of mine" — it never learns which site a visitor wanted, which matters because the visitor
    /// must name its target before the host has proved it holds anything. And because the handshake hash salts it,
    /// the value differs on every visit, so it is no use as a handle for linking one visit to the next.</para>
    ///
    /// <para>The host recomputes this for each Signet it hosts and compares — N cheap derivations, no lookup table,
    /// and nothing to store. It is not a secret: anyone holding the Sigil (i.e. the site's public address) can
    /// compute it for a session whose handshake hash they know. It hides the target from parties who do not already
    /// know it, which is exactly the set that should not learn it.</para>
    /// </summary>
    public static byte[] ShrineTargetTag(ICryptoSuite suite, ReadOnlySpan<byte> handshakeHash, Sigil target)
    {
        ArgumentNullException.ThrowIfNull(suite);
        return suite.Kdf.DeriveKey(target.Span, handshakeHash, System.Text.Encoding.UTF8.GetBytes(ShrineTargetInfo), 32);
    }

    /// <summary>
    /// Runs the initiator side (the node that dialled out). When <paramref name="expectedPeer"/> is the Signet of a
    /// Shrine, pass it as <paramref name="target"/> too: an endpoint serving several Shrines needs to be told which
    /// one is wanted, and this is what tells it — blinded, and inside the encrypted transport.
    /// <paramref name="policy"/> decides whether a peer limited to Conjunction v2 is accepted; left null, it is
    /// <see cref="ConjunctionPolicy.Bridged"/>, which accepts one.
    /// </summary>
    public static Task<NoiseConjunctionResult> InitiateAsync(
        IVessel vessel, NodeIdentity identity, Concordium network, ICryptoSuite suite,
        Sigil? expectedPeer = null, CancellationToken cancellationToken = default, Sigil? target = null,
        ConjunctionPolicy? policy = null)
        => RunAsync(vessel, identity, network, suite, initiator: true, expectedPeer, null, target, policy, cancellationToken);

    /// <summary>Runs the responder side (the node that accepted a connection).</summary>
    public static Task<NoiseConjunctionResult> AcceptAsync(
        IVessel vessel, NodeIdentity identity, Concordium network, ICryptoSuite suite,
        CancellationToken cancellationToken = default, ConjunctionPolicy? policy = null)
        => RunAsync(vessel, identity, network, suite, initiator: false, expectedPeer: null, null, null, policy, cancellationToken);

    /// <summary>
    /// Responder side for an endpoint that may serve several identities. <paramref name="resolveIdentity"/> is handed
    /// the blinded target the initiator asked for (see <see cref="ShrineTargetTag"/>) and returns the identity to
    /// present, or null to refuse the visit with a reason the initiator can read.
    ///
    /// <para>This is why the responder reads the peer's binding before sending its own: the choice of which key to
    /// present cannot be made until the visitor has said what it came for, and it says so inside Noise. No selector
    /// ever crosses the wire in the clear, so the network learns neither that this is a site visit nor which site.</para>
    /// </summary>
    public static Task<NoiseConjunctionResult> AcceptAsync(
        IVessel vessel, NodeIdentity fallbackIdentity, Concordium network, ICryptoSuite suite,
        Func<ReadOnlyMemory<byte>, byte[], NodeIdentity?> resolveIdentity, CancellationToken cancellationToken = default,
        ConjunctionPolicy? policy = null)
        => RunAsync(vessel, fallbackIdentity, network, suite, initiator: false, expectedPeer: null,
            resolveIdentity ?? throw new ArgumentNullException(nameof(resolveIdentity)), null, policy, cancellationToken);

    private static async Task<NoiseConjunctionResult> RunAsync(
        IVessel vessel, NodeIdentity identity, Concordium network, ICryptoSuite suite,
        bool initiator, Sigil? expectedPeer, Func<ReadOnlyMemory<byte>, byte[], NodeIdentity?>? resolveIdentity,
        Sigil? target, ConjunctionPolicy? policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(vessel);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(suite);
        if (!suite.IsSecure)
            throw new NoiseConjunctionException("Noise transport requires a secure crypto suite (real key agreement).");

        // The policy is read once, so the handshake offered and the version then accepted are judged at one instant.
        policy ??= ConjunctionPolicy.Bridged;
        var now = DateTimeOffset.UtcNow;
        var requirePostQuantum = !policy.AllowsClassical(now);

        // `ran` is the Conjunction whose handshake was actually run on this connection.
        var (transport, ran) = initiator
            ? await InitiateTransportAsync(vessel, suite, requirePostQuantum, cancellationToken).ConfigureAwait(false)
            : await AcceptTransportAsync(vessel, suite, requirePostQuantum, cancellationToken).ConfigureAwait(false);
        var secure = new NoiseVessel(vessel, transport);

        // Identity binding over the now-encrypted transport. Each side also advertises the ordinal range of
        // the Conjunction protocol it speaks (CupriMark), and signs the handshake hash TOGETHER WITH that
        // range: so the advertised range is bound to both this identity and this session — a downgrade that
        // rewrites the range can't survive signature verification. The range travels inside the Noise-
        // encrypted channel, so it is confidential as well (no on-path observer learns how old a build is).
        var mine = CupriMarks.Supported(CupriMarks.Conjunction);
        byte[] peerBinding;
        if (initiator)
        {
            // The initiator names the Shrine it wants, blinded (see ShrineTargetTag). Empty for ordinary pairing.
            var targetTag = target is { } wanted
                ? ShrineTargetTag(suite, transport.HandshakeHash, wanted)
                : [];
            await secure.SendAsync(
                HandshakeStream,
                BuildBinding(identity, network, suite, ran, transport.HandshakeHash, mine.Min, mine.Max, targetTag),
                cancellationToken).ConfigureAwait(false);
            peerBinding = await ReceiveAsync(secure, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            // Read first, then answer. A responder serving several Shrines cannot know which identity to present
            // until the initiator has said, and it says so in here — inside Noise, so nothing on the path learns it.
            peerBinding = await ReceiveAsync(secure, cancellationToken).ConfigureAwait(false);

            if (resolveIdentity is not null)
            {
                var requested = ParseBinding(peerBinding, ran).TargetTag;
                if (resolveIdentity(requested, transport.HandshakeHash) is not { } resolved)
                {
                    // Say so rather than falling silent or presenting the wrong key: an unanswerable visit should
                    // fail here, with a reason, not later as a session in which every rite is mysteriously dead.
                    await secure.SendAsync(HandshakeStream, BuildRefusal("no such Shrine at this endpoint"), cancellationToken)
                        .ConfigureAwait(false);
                    throw new NoiseConjunctionException("No hosted Shrine matched the address the visitor pinned.");
                }

                identity = resolved;
            }

            await secure.SendAsync(
                HandshakeStream,
                BuildBinding(identity, network, suite, ran, transport.HandshakeHash, mine.Min, mine.Max),
                cancellationToken).ConfigureAwait(false);
        }

        var (peerNetwork, peerSealPublicKey, peerMin, peerMax, peerSignature, _) = ParseBinding(peerBinding, ran);
        if (peerNetwork != network)
            throw new NoiseConjunctionException("Peer belongs to a different network (Concordium).");
        if (peerMin > peerMax)
            throw new NoiseConjunctionException("Peer advertised a malformed Conjunction version range.");
        if (!suite.Verifier.Verify(BindingContext(ran, transport.HandshakeHash, peerMin, peerMax), peerSignature, peerSealPublicKey))
            throw new NoiseConjunctionException("Peer identity binding did not verify against the handshake.");

        var peerSigil = Sigil.FromSealPublicKey(peerSealPublicKey);
        if (expectedPeer is { } expected && peerSigil != expected)
            throw new NoiseConjunctionException("Peer Sigil did not match the expected identity from the Intonation.");

        // Range-negotiate the Conjunction version instead of hard-failing on an equality check: the highest
        // ordinal both speak, at or above our security floor. A peer too old to meet the floor is rejected
        // with a typed reason rather than silently partitioned.
        var negotiation = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(peerMin, peerMax), policy, now);
        if (!negotiation.Accepted)
            throw new NoiseConjunctionException(
                $"Conjunction version negotiation failed ({negotiation.Reason}); peer offered [{peerMin}..{peerMax}], our floor is {negotiation.EffectiveFloor}.");

        // Both ranges are signed, so the version the two nodes share is not something the path can alter. If it is
        // not the one that ran, something between them removed the offer or the answer: refuse rather than carry on
        // under the weaker handshake.
        if (negotiation.SelectedOrdinal != ran)
            throw new NoiseConjunctionException(
                $"The peer and this node both speak Conjunction v{negotiation.SelectedOrdinal}, but the handshake ran as v{ran}.");

        return new NoiseConjunctionResult(secure, peerSigil, peerSealPublicKey, ran);
    }

    /// <summary>
    /// The initiator's handshake. Unless v3 is required, the first message is the Noise_XX one with the ML-KEM
    /// encapsulation key as its payload: a responder limited to v2 reads a Noise_XX message and answers it, and a
    /// responder that speaks v3 answers the key instead. The two answers differ in length, which is how the
    /// initiator knows which one it got. Noise_XX hashes its payload, so a v2 handshake only completes if the
    /// responder saw the offer.
    /// </summary>
    private static async Task<(NoiseTransport Transport, ushort Ordinal)> InitiateTransportAsync(
        IVessel vessel, ICryptoSuite suite, bool requirePostQuantum, CancellationToken cancellationToken)
    {
        var postQuantum = new NoiseKemHandshakeState(suite, initiator: true);
        var offer = postQuantum.WriteMessage(); // -> e

        NoiseHandshakeState? classical = null;
        if (!requirePostQuantum)
        {
            var noiseStatic = suite.Agreement.Generate();
            classical = new NoiseHandshakeState(suite, initiator: true, (noiseStatic.PrivateKey, noiseStatic.PublicKey));
        }

        await SendAsync(vessel, classical?.WriteMessage(offer) ?? offer, cancellationToken).ConfigureAwait(false);
        var answer = await ReceiveAsync(vessel, cancellationToken).ConfigureAwait(false);

        if (answer.Length != ClassicalSecondMessageLength)
        {
            ReadHandshakeMessage(() => postQuantum.ReadMessage(answer)); // <- ekem
            return (postQuantum.Split(), PostQuantumOrdinal);
        }

        if (classical is null)
            throw new NoiseConjunctionException(
                "The peer speaks only the classical handshake (Conjunction v2), and this node requires the post-quantum one.");

        // Noise_XX: -> e ; <- e, ee, s, es ; -> s, se
        ReadHandshakeMessage(() => classical.ReadMessage(answer));
        await SendAsync(vessel, classical.WriteMessage(), cancellationToken).ConfigureAwait(false);
        return (classical.Split(), ClassicalOrdinal);
    }

    /// <summary>
    /// The responder's handshake, chosen by what the initiator sent: an encapsulation key (v3 only), a Noise_XX
    /// message carrying one (both), or a bare Noise_XX message (v2 only). Offered v3, it runs v3.
    /// </summary>
    private static async Task<(NoiseTransport Transport, ushort Ordinal)> AcceptTransportAsync(
        IVessel vessel, ICryptoSuite suite, bool requirePostQuantum, CancellationToken cancellationToken)
    {
        var first = await ReceiveAsync(vessel, cancellationToken).ConfigureAwait(false);

        if (first.Length == ClassicalFirstMessageLength)
        {
            if (requirePostQuantum)
                throw new NoiseConjunctionException(
                    "The peer speaks only the classical handshake (Conjunction v2), and this node requires the post-quantum one.");

            var noiseStatic = suite.Agreement.Generate();
            var classical = new NoiseHandshakeState(suite, initiator: false, (noiseStatic.PrivateKey, noiseStatic.PublicKey));
            ReadHandshakeMessage(() => classical.ReadMessage(first));
            await SendAsync(vessel, classical.WriteMessage(), cancellationToken).ConfigureAwait(false);
            var third = await ReceiveAsync(vessel, cancellationToken).ConfigureAwait(false);
            ReadHandshakeMessage(() => classical.ReadMessage(third));
            return (classical.Split(), ClassicalOrdinal);
        }

        // Either the key alone, or the key behind the Noise_XX message of an initiator that speaks both.
        var both = first.Length == ClassicalFirstMessageLength + suite.Kem.EncapsulationKeySize;
        var offer = both ? first.AsSpan(ClassicalFirstMessageLength).ToArray() : first;

        var postQuantum = new NoiseKemHandshakeState(suite, initiator: false);
        ReadHandshakeMessage(() => postQuantum.ReadMessage(offer));
        byte[] answer;
        try
        {
            answer = postQuantum.WriteMessage();
        }
        catch (NoiseException e)
        {
            throw new NoiseConjunctionException($"The transport handshake failed: {e.Message}");
        }

        await SendAsync(vessel, answer, cancellationToken).ConfigureAwait(false);
        return (postQuantum.Split(), PostQuantumOrdinal);
    }

    private static byte[] BuildBinding(
        NodeIdentity identity, Concordium network, ICryptoSuite suite, ushort ordinal, byte[] handshakeHash, ushort min, ushort max,
        ReadOnlySpan<byte> targetTag = default)
    {
        var signature = suite.CreateSigner(identity.Seal.PrivateKey).Sign(BindingContext(ordinal, handshakeHash, min, max));
        var w = new CodexWriter();
        w.WriteByte((byte)ordinal); // the binding format carries the number of the Conjunction it belongs to
        w.WriteString(network.Value);
        w.WriteBytes(identity.Seal.PublicKey);
        w.WriteVarUInt(min);
        w.WriteVarUInt(max);
        w.WriteBytes(signature);
        // Trailing field, same backward-compatible pattern as Moniker and WebRtcEndpoint: a peer that predates it
        // simply sends nothing here, and a host that reads nothing falls back to the one Shrine it serves. It sits
        // outside the signed context deliberately — it names what the initiator wants, not what it is, and the
        // handshake hash inside the tag already binds it to this session.
        w.WriteBytes(targetTag);
        return w.ToArray();
    }

    private static (Concordium Network, byte[] SealPublicKey, ushort Min, ushort Max, byte[] Signature, byte[] TargetTag)
        ParseBinding(ReadOnlySpan<byte> data, ushort ordinal)
    {
        var r = new CodexReader(data);
        var version = r.ReadByte();
        if (version == RefusalMarker)
            throw new NoiseConjunctionException(
                $"The host refused the visit: {r.ReadString()}. It answered on this endpoint but serves no Shrine at " +
                "the address that was pinned.");
        if (version == RetiredBindingVersion)
            throw new NoiseConjunctionException(
                "The peer speaks a retired version of the Conjunction (identity-binding format 1). It must be " +
                "upgraded before it can pair with this node.");
        if (version != ordinal)
            throw new NoiseConjunctionException("The identity binding is not in the format of the handshake that ran.");
        var network = new Concordium(r.ReadString());
        var sealPublicKey = r.ReadBytes().ToArray();
        var min = ReadOrdinal(ref r);
        var max = ReadOrdinal(ref r);
        var signature = r.ReadBytes().ToArray();
        var targetTag = r.Remaining > 0 ? r.ReadBytes().ToArray() : [];
        return (network, sealPublicKey, min, max, signature, targetTag);
    }

    /// <summary>
    /// Reads one handshake message. A responder reads the first one only after it has taken the offer out of it, so
    /// what remains is reserved and must be empty: accepting it would let unauthenticated bytes into the transcript
    /// unseen.
    /// </summary>
    private static void ReadHandshakeMessage(Func<byte[]> read)
    {
        byte[] payload;
        try
        {
            payload = read();
        }
        catch (NoiseException e)
        {
            throw new NoiseConjunctionException(
                $"The transport handshake failed: {e.Message} A peer speaking a version of the Conjunction this node " +
                "does not produces exactly this.");
        }

        if (payload.Length != 0)
            throw new NoiseConjunctionException("The peer sent a handshake payload that is not defined.");
    }

    private static byte[] BuildRefusal(string reason)
    {
        var w = new CodexWriter();
        w.WriteByte(RefusalMarker);
        w.WriteString(reason);
        return w.ToArray();
    }

    private static ushort ReadOrdinal(ref CodexReader r)
    {
        var value = r.ReadVarUInt();
        if (value > ushort.MaxValue)
            throw new NoiseConjunctionException("Peer advertised an out-of-range Conjunction ordinal.");
        return (ushort)value;
    }

    /// <summary>
    /// The exact bytes signed by the identity binding: the binding label, the Noise handshake hash, then the
    /// advertised Conjunction ordinal range (4 bytes, big-endian). Both peers derive this identically, so signing
    /// it ties the advertised range to the session and makes any tampering fail verification.
    /// </summary>
    private static byte[] BindingContext(ushort ordinal, byte[] handshakeHash, ushort min, ushort max)
    {
        var label = BindingLabel(ordinal);
        var context = new byte[label.Length + handshakeHash.Length + 4];
        label.CopyTo(context);
        handshakeHash.CopyTo(context, label.Length);
        var i = label.Length + handshakeHash.Length;
        context[i] = (byte)(min >> 8);
        context[i + 1] = (byte)min;
        context[i + 2] = (byte)(max >> 8);
        context[i + 3] = (byte)max;
        return context;
    }

    private static ValueTask SendAsync(IVessel vessel, byte[] payload, CancellationToken cancellationToken)
        => vessel.SendAsync(HandshakeStream, payload, cancellationToken);

    private static async Task<byte[]> ReceiveAsync(IVessel vessel, CancellationToken cancellationToken)
    {
        var frame = await vessel.ReceiveAsync(cancellationToken).ConfigureAwait(false)
                    ?? throw new NoiseConjunctionException("Vessel closed during the handshake.");
        if (frame.StreamId != HandshakeStream)
            throw new NoiseConjunctionException(
                $"Unexpected frame on stream {frame.StreamId} during the handshake. A peer speaking a retired " +
                "version of the Conjunction produces exactly this.");
        return frame.Payload;
    }
}
