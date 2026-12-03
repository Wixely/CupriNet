using System.Net;
using System.Threading.Channels;
using CupriNet.Abstractions;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Noise;
using CupriNet.Vessel;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The Conjunction as it appears on the wire: the two handshake messages, what a peer on a retired version gets, and
/// what someone sitting between the two ends can and cannot do.
/// </summary>
public class ConjunctionHandshakeWireTests
{
    private const int FirstMessage = 32 + 1568;            // an X25519 key and an ML-KEM-1024 encapsulation key
    private const int SecondMessage = 32 + 1568 + 16 + 16; // an X25519 key, the sealed ciphertext, the payload's tag

    private static readonly Concordium Network = new("example.chat");
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task Handshake_IsTwoMessages_ThenTheBindings()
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
        Assert.Equal(4, (int)joinerResult.ConjunctionVersion);
        Assert.Equal(4, (int)hostResult.ConjunctionVersion);
        Assert.Equal(64, joinerResult.Vessel.HandshakeHash.Length);

        // -> e, e1 (1600), then the initiator's binding; <- e, ee, ekem1 (1632), then the responder's binding.
        Assert.Equal(2, client.Sent.Count);
        Assert.Equal(2, server.Sent.Count);
        Assert.Equal(FirstMessage, client.Sent[0].Payload.Length);
        Assert.Equal(SecondMessage, server.Sent[0].Payload.Length);
        Assert.All(client.Sent.Concat(server.Sent), frame => Assert.Equal(0, frame.StreamId));
    }

    [Theory]
    [InlineData(32)]    // the first message of Noise_XX, which Conjunction v1 and v2 opened with
    [InlineData(1568)]  // an ML-KEM key alone, which a v3 node that spoke nothing else opened with
    public async Task Responder_RefusesTheFirstMessageOfARetiredHandshake(int length)
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var (client, server) = PipeVessel.Pair();

        await client.SendAsync(0, new byte[length], cts.Token);

        await Assert.ThrowsAsync<NoiseConjunctionException>(
            async () => await NoiseConjunction.AcceptAsync(server, NodeIdentity.Generate(suite), Network, suite, cts.Token));
        Assert.Empty(server.Sent); // it answers nothing
    }

    [Fact]
    public async Task Initiator_RefusesTheAnswerOfARetiredHandshake()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var suite = CryptoSuites.Secure();
        var (client, server) = PipeVessel.Pair();

        var initiate = NoiseConjunction.InitiateAsync(client, NodeIdentity.Generate(suite), Network, suite, cancellationToken: cts.Token);
        await server.ReceiveAsync(cts.Token);
        await server.SendAsync(0, new byte[96], cts.Token); // Noise_XX's second message

        var failure = await Assert.ThrowsAsync<NoiseConjunctionException>(async () => await initiate);
        Assert.Contains("retired version", failure.Message);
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
    /// The handshake has no keys that outlive the connection, so by itself it cannot tell a peer from an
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
        asResponder.ReadMessage((await towardsClient.ReceiveAsync(ct))!.Value.Payload);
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
