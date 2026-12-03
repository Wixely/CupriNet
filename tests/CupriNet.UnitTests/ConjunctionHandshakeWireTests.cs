using System.Net;
using System.Text;
using System.Threading.Channels;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Marks;
using CupriNet.Noise;
using CupriNet.Vessel;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The Conjunction as it appears on the wire. A node speaks two handshakes — v3 (ML-KEM-1024) and v2 (Noise_XX
/// over X25519) — and may require v3. These cover every pairing of a node that speaks both, a node that requires
/// v3, and a peer limited to v2, and what someone sitting between two ends can and cannot do.
/// </summary>
public class ConjunctionHandshakeWireTests
{
    private const int ClassicalKey = 32;
    private const int KemKey = 1568;
    private const int KemAnswer = 1584;

    private static readonly Concordium Network = new("example.chat");
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task TwoNodesThatSpeakBoth_RunThePostQuantumHandshake()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var host = NodeIdentity.Generate(suite);
        var joiner = NodeIdentity.Generate(suite);
        var (client, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(client, joiner, Network, suite, expectedPeer: host.Sigil, cancellationToken: cts.Token);
        var accept = NoiseConjunction.AcceptAsync(server, host, Network, suite, cts.Token);
        var joinerResult = await initiate;
        var hostResult = await accept;

        Assert.Equal(host.Sigil, joinerResult.PeerSigil);
        Assert.Equal(joiner.Sigil, hostResult.PeerSigil);
        Assert.Equal(3, (int)joinerResult.ConjunctionVersion);
        Assert.Equal(3, (int)hostResult.ConjunctionVersion);
        Assert.Equal(64, joinerResult.Vessel.HandshakeHash.Length);

        // -> the offer of both (an X25519 key, then the ML-KEM key), then the initiator's binding;
        // <- ekem ‖ tag, then the responder's binding. No third handshake message.
        Assert.Equal(2, client.Sent.Count);
        Assert.Equal(2, server.Sent.Count);
        Assert.Equal(ClassicalKey + KemKey, client.Sent[0].Payload.Length);
        Assert.Equal(KemAnswer, server.Sent[0].Payload.Length);
        Assert.All(client.Sent.Concat(server.Sent), frame => Assert.Equal(0, frame.StreamId));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task ANodeThatRequiresPostQuantum_ConnectsWithOneThatSpeaksBoth(bool initiatorRequires, bool responderRequires)
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var host = NodeIdentity.Generate(suite);
        var joiner = NodeIdentity.Generate(suite);
        var (client, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(
            client, joiner, Network, suite, expectedPeer: host.Sigil, cancellationToken: cts.Token, policy: Policy(initiatorRequires));
        var accept = NoiseConjunction.AcceptAsync(server, host, Network, suite, cts.Token, policy: Policy(responderRequires));

        Assert.Equal(3, (int)(await initiate).ConjunctionVersion);
        Assert.Equal(3, (int)(await accept).ConjunctionVersion);

        // An initiator that requires it sends the ML-KEM key alone.
        Assert.Equal(initiatorRequires ? KemKey : ClassicalKey + KemKey, client.Sent[0].Payload.Length);
    }

    private static ConjunctionPolicy Policy(bool requirePostQuantum)
        => requirePostQuantum ? ConjunctionPolicy.PostQuantumOnly : ConjunctionPolicy.Bridged;

    [Fact]
    public void ABridge_LetsTheClassicalHandshakeIn_UntilItRunsOut()
    {
        var now = DateTimeOffset.UtcNow;
        Assert.True(ConjunctionPolicy.Bridged.AllowsClassical(now));
        Assert.True(ConjunctionPolicy.Bridged.AllowsClassical(now.AddYears(50)));
        Assert.False(ConjunctionPolicy.PostQuantumOnly.AllowsClassical(now));

        var until = ConjunctionPolicy.BridgedUntil(now.AddDays(30));
        Assert.True(until.AllowsClassical(now));
        Assert.False(until.AllowsClassical(now.AddDays(31)));
    }

    [Fact]
    public async Task ABridgeThatHasRunOut_RefusesAClassicalOnlyPeer_AndStillTakesOneThatSpeaksBoth()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var expired = ConjunctionPolicy.BridgedUntil(DateTimeOffset.UtcNow.AddDays(-1));

        var (oldClient, oldServer) = PipeVessel.Pair();
        await oldClient.SendAsync(0, new byte[ClassicalKey], cts.Token); // Noise_XX's first message
        var failure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await NoiseConjunction.AcceptAsync(
            oldServer, NodeIdentity.Generate(suite), Network, suite, cts.Token, policy: expired));
        Assert.Contains("requires the post-quantum", failure.Message);

        var host = NodeIdentity.Generate(suite);
        var (client, server) = PipeVessel.Pair();
        var initiate = NoiseConjunction.InitiateAsync(client, NodeIdentity.Generate(suite), Network, suite, expectedPeer: host.Sigil, cancellationToken: cts.Token);
        var accept = NoiseConjunction.AcceptAsync(server, host, Network, suite, cts.Token, policy: expired);
        Assert.Equal(3, (int)(await initiate).ConjunctionVersion);
        Assert.Equal(3, (int)(await accept).ConjunctionVersion);
    }

    [Fact]
    public async Task ANodeThatSpeaksBoth_ConnectsToAClassicalOnlyResponder()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var host = NodeIdentity.Generate(suite);
        var joiner = NodeIdentity.Generate(suite);
        var (client, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(client, joiner, Network, suite, expectedPeer: host.Sigil, cancellationToken: cts.Token);
        var legacy = ClassicalOnlyPeer.RunAsync(server, initiator: false, suite, host, min: 2, max: 2, cts.Token);

        var result = await initiate;
        Assert.Equal(2, (int)result.ConjunctionVersion);
        Assert.Equal(host.Sigil, result.PeerSigil);
        Assert.Equal(32, result.Vessel.HandshakeHash.Length);
        Assert.Equal(joiner.Sigil, await legacy);

        // The offer, Noise_XX's third message, the binding.
        Assert.Equal(3, client.Sent.Count);
    }

    [Fact]
    public async Task ANodeThatSpeaksBoth_AcceptsAClassicalOnlyInitiator()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var host = NodeIdentity.Generate(suite);
        var joiner = NodeIdentity.Generate(suite);
        var (client, server) = PipeVessel.Pair();

        var legacy = ClassicalOnlyPeer.RunAsync(client, initiator: true, suite, joiner, min: 2, max: 2, cts.Token);
        var accept = NoiseConjunction.AcceptAsync(server, host, Network, suite, cts.Token);

        var result = await accept;
        Assert.Equal(2, (int)result.ConjunctionVersion);
        Assert.Equal(joiner.Sigil, result.PeerSigil);
        Assert.Equal(host.Sigil, await legacy);
    }

    [Fact]
    public async Task AResponderThatRequiresPostQuantum_RefusesAClassicalOnlyInitiator()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var (client, server) = PipeVessel.Pair();

        await client.SendAsync(0, new byte[ClassicalKey], cts.Token); // Noise_XX's first message

        var failure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await NoiseConjunction.AcceptAsync(
            server, NodeIdentity.Generate(suite), Network, suite, cts.Token, policy: ConjunctionPolicy.PostQuantumOnly));
        Assert.Contains("requires the post-quantum", failure.Message);
        Assert.Empty(server.Sent); // it answers nothing
    }

    [Fact]
    public async Task AnInitiatorThatRequiresPostQuantum_RefusesAClassicalOnlyResponder()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var host = NodeIdentity.Generate(suite);
        var (client, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(
            client, NodeIdentity.Generate(suite), Network, suite, cancellationToken: cts.Token, policy: ConjunctionPolicy.PostQuantumOnly);
        // The peer reads the first 32 bytes of the ML-KEM key as an X25519 key and answers Noise_XX.
        var legacy = ClassicalOnlyPeer.RunAsync(server, initiator: false, suite, host, min: 2, max: 2, cts.Token);

        var failure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await initiate);
        Assert.Contains("requires the post-quantum", failure.Message);
        Assert.Single(client.Sent); // and goes no further
        await client.DisposeAsync();
        await Assert.ThrowsAnyAsync<Exception>(async () => await legacy);
    }

    /// <summary>
    /// Someone on the path removes the ML-KEM key from the first message, so that the responder sees a peer limited
    /// to v2 and the two settle for the handshake that can be broken later. Noise_XX hashes its payload: the
    /// initiator hashed the key, the responder did not, and the handshake does not complete.
    /// </summary>
    [Fact]
    public async Task RemovingTheOfferOnTheWay_DoesNotDowngradeTheHandshake()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        var suite = CryptoSuites.Secure();
        var (client, towardsClient) = PipeVessel.Pair();
        var (towardsServer, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(client, NodeIdentity.Generate(suite), Network, suite, cancellationToken: ct);
        var accept = NoiseConjunction.AcceptAsync(server, NodeIdentity.Generate(suite), Network, suite, ct);

        var offer = (await towardsClient.ReceiveAsync(ct))!.Value.Payload;
        await towardsServer.SendAsync(0, offer[..ClassicalKey], ct);
        var answer = (await towardsServer.ReceiveAsync(ct))!.Value.Payload;
        Assert.Equal(96, answer.Length); // the responder did fall back to Noise_XX
        await towardsClient.SendAsync(0, answer, ct);

        await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await initiate);
        await towardsServer.DisposeAsync();
        await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await accept);
    }

    /// <summary>
    /// The second defence, which does not rest on the transcript: both version ranges are signed. A peer that ran
    /// the classical handshake and then says it speaks v3 is refused, whichever side it is on.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APeerThatSpeaksPostQuantum_ButRanTheClassicalHandshake_IsRefused(bool peerInitiates)
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var (client, server) = PipeVessel.Pair();

        var peer = ClassicalOnlyPeer.RunAsync(
            peerInitiates ? client : server, peerInitiates, suite, NodeIdentity.Generate(suite), min: 2, max: 3, cts.Token);
        var node = peerInitiates
            ? NoiseConjunction.AcceptAsync(server, NodeIdentity.Generate(suite), Network, suite, cts.Token)
            : NoiseConjunction.InitiateAsync(client, NodeIdentity.Generate(suite), Network, suite, cancellationToken: cts.Token);

        var failure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await node);
        Assert.Contains("ran as v2", failure.Message);
        try { await peer; } catch { /* not under test */ }
    }

    [Fact]
    public async Task Responder_RefusesAHandshakePayload()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var (client, server) = PipeVessel.Pair();

        var first = new NoiseKemHandshakeState(suite, initiator: true).WriteMessage("extra"u8);
        await client.SendAsync(0, first, cts.Token);

        var failure = await Assert.ThrowsAsync<NoiseConjunctionException>(
            async () => await NoiseConjunction.AcceptAsync(server, NodeIdentity.Generate(suite), Network, suite, cts.Token));
        Assert.Contains("payload", failure.Message);
    }

    /// <summary>
    /// The post-quantum handshake has no keys that outlive the connection, so by itself it cannot tell a peer from an
    /// interloper: anyone can complete one with each end. What stops them is the binding. Each end signs its own
    /// handshake hash, the interloper's two handshakes have two different hashes, and a signature carried from one to
    /// the other verifies against the wrong one.
    /// </summary>
    [Fact]
    public async Task SomeoneInTheMiddle_CannotCarryABindingAcross()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        var suite = CryptoSuites.Secure();
        var host = NodeIdentity.Generate(suite);
        var joiner = NodeIdentity.Generate(suite);

        var (client, towardsClient) = PipeVessel.Pair();
        var (towardsServer, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(client, joiner, Network, suite, expectedPeer: host.Sigil, cancellationToken: ct);
        var accept = NoiseConjunction.AcceptAsync(server, host, Network, suite, ct);

        // One handshake with each end.
        var asResponder = new NoiseKemHandshakeState(suite, initiator: false);
        var asInitiator = new NoiseKemHandshakeState(suite, initiator: true);
        asResponder.ReadMessage((await towardsClient.ReceiveAsync(ct))!.Value.Payload.AsSpan(ClassicalKey));
        await towardsServer.SendAsync(0, asInitiator.WriteMessage(), ct);
        asInitiator.ReadMessage((await towardsServer.ReceiveAsync(ct))!.Value.Payload);
        await towardsClient.SendAsync(0, asResponder.WriteMessage(), ct);
        var withClient = asResponder.Split();
        var withServer = asInitiator.Split();
        Assert.NotEqual(withClient.HandshakeHash, withServer.HandshakeHash);

        // It can read the joiner's binding, and pass it on under the other session's key.
        var binding = withClient.Decrypt((await towardsClient.ReceiveAsync(ct))!.Value.Payload);
        await towardsServer.SendAsync(0, withServer.Encrypt(binding), ct);

        // The host answers with its own binding (it reads first, then answers), then verifies the joiner's and fails.
        var hostFailure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await accept);
        Assert.Contains("did not verify", hostFailure.Message);

        // The same in the other direction.
        var hostBinding = withServer.Decrypt((await towardsServer.ReceiveAsync(ct))!.Value.Payload);
        await towardsClient.SendAsync(0, withClient.Encrypt(hostBinding), ct);
        var joinerFailure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await initiate);
        Assert.Contains("did not verify", joinerFailure.Message);
    }

    /// <summary>
    /// A peer as Conjunction v2 defines it, written out by hand: Noise_XX over X25519, then a format-2 binding. It
    /// stands in for a node from before v3, which reads the first 32 bytes of whatever it is sent as an X25519 key
    /// and takes the rest as a payload it discards.
    /// </summary>
    private static class ClassicalOnlyPeer
    {
        /// <summary>Runs the handshake and returns the Sigil the other end presented.</summary>
        public static async Task<Sigil> RunAsync(
            IVessel vessel, bool initiator, ICryptoSuite suite, NodeIdentity identity, ushort min, ushort max, CancellationToken ct)
        {
            var handshake = new NoiseHandshakeState(suite, initiator, suite.Agreement.Generate());
            if (initiator)
            {
                await vessel.SendAsync(0, handshake.WriteMessage(), ct);
                handshake.ReadMessage(await NextAsync(vessel, ct));
                await vessel.SendAsync(0, handshake.WriteMessage(), ct);
            }
            else
            {
                handshake.ReadMessage(await NextAsync(vessel, ct));
                await vessel.SendAsync(0, handshake.WriteMessage(), ct);
                handshake.ReadMessage(await NextAsync(vessel, ct));
            }

            var transport = handshake.Split();
            var secure = new NoiseVessel(vessel, transport);

            byte[] context = [.. "cuprinet/conjunction/binding/v2"u8, .. transport.HandshakeHash, (byte)(min >> 8), (byte)min, (byte)(max >> 8), (byte)max];
            var w = new CodexWriter();
            w.WriteByte(2);
            w.WriteString(Network.Value);
            w.WriteBytes(identity.Seal.PublicKey);
            w.WriteVarUInt(min);
            w.WriteVarUInt(max);
            w.WriteBytes(suite.CreateSigner(identity.Seal.PrivateKey).Sign(context));
            w.WriteBytes([]);

            byte[] theirs;
            if (initiator)
            {
                await secure.SendAsync(0, w.ToArray(), ct);
                theirs = await NextAsync(secure, ct);
            }
            else
            {
                theirs = await NextAsync(secure, ct);
                await secure.SendAsync(0, w.ToArray(), ct);
            }

            var r = new CodexReader(theirs);
            if (r.ReadByte() != 2)
                throw new InvalidOperationException("Expected a format-2 binding.");
            r.ReadString();
            return Sigil.FromSealPublicKey(r.ReadBytes());
        }

        private static async Task<byte[]> NextAsync(IVessel vessel, CancellationToken ct)
            => (await vessel.ReceiveAsync(ct) ?? throw new InvalidOperationException("Closed.")).Payload;
    }

    /// <summary>One end of an in-memory connection that keeps what it sent.</summary>
    private sealed class PipeVessel : IVessel
    {
        private readonly Channel<VesselFrame> _incoming = Channel.CreateUnbounded<VesselFrame>();
        private PipeVessel _peer = null!;

        public List<(int StreamId, byte[] Payload)> Sent { get; } = [];

        public EndPoint? RemoteEndPoint => null;

        public EndPoint? LocalEndPoint => null;

        public static (PipeVessel A, PipeVessel B) Pair()
        {
            var a = new PipeVessel();
            var b = new PipeVessel();
            a._peer = b;
            b._peer = a;
            return (a, b);
        }

        public ValueTask SendAsync(ushort streamId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            var bytes = payload.ToArray();
            lock (Sent)
                Sent.Add((streamId, bytes));
            _peer._incoming.Writer.TryWrite(new VesselFrame(streamId, bytes));
            return ValueTask.CompletedTask;
        }

        public async ValueTask<VesselFrame?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                return await _incoming.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                return null;
            }
        }

        public ValueTask DisposeAsync()
        {
            _peer._incoming.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }
}
