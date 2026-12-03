using System.Net;
using System.Threading.Channels;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Arcanum;
using CupriNet.Codex;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Courier;
using CupriNet.Hosting;
using CupriNet.Rites;
using Xunit;
using Xunit.Abstractions;

namespace CupriNet.UnitTests;

public class CourierTests(ITestOutputHelper output)
{
    private static readonly Concordium Network = new("courier.test");
    private static CourierDescription Description(ushort port = 12345) => new("abcd", new string('x', 22),
        new byte[32], [new("127.0.0.1", port, 123, "host")]);

    [Theory]
    [InlineData("relay", "127.0.0.1")]
    [InlineData("host", "0.0.0.0")]
    [InlineData("host", "224.0.0.1")]
    [InlineData("host", "ff02::1")]
    [InlineData("host", "remote.example")]
    [InlineData("host", "bad\r\nname.local")]
    public void Description_RejectsRelayAndInvalidCandidates(string kind, string host)
        => Assert.Throws<CodexFormatException>(() => (Description() with { Candidates = [new(host, 1, 1, kind)] }).Encode());

    [Theory]
    [InlineData("10.0.0.2")]
    [InlineData("192.168.1.3")]
    [InlineData("::1")]
    [InlineData("867b120d-b219-432b-91e1-4f37fa458e55.local")]
    public void Description_PreservesLanAndMdnsCandidates(string host)
    {
        var wire = (Description() with { Candidates = [new(host, 10, 123, "host")] }).Encode();
        Assert.Equal(host, Assert.Single(CourierDescription.Decode(wire).Candidates).Host);
    }

    [Fact]
    public void Codec_RejectsUnknownVersionsOversizedAndTrailingData()
    {
        var wire = CourierProtocol.Encode(new(CourierVerb.Notify, Attempt: new byte[16], Description: Description()));
        Assert.Throws<CodexFormatException>(() => CourierProtocol.Decode([.. wire, 0]));
        wire[1] = 255;
        Assert.Throws<CodexFormatException>(() => CourierProtocol.Decode(wire));
        Assert.Throws<CodexFormatException>(() => CourierProtocol.Decode(new byte[CourierProtocol.MaxFrameBytes + 1]));
        Assert.Throws<CodexFormatException>(() => CourierDescription.Decode([.. Description().Encode(), 0]));
    }

    [Fact]
    public async Task Consent_IsCheckedBeforeOpeningATransport()
    {
        var opened = false;
        var suite = CryptoSuites.Secure();
        await Assert.ThrowsAsync<InvalidOperationException>(() => CourierClient.ConnectAsync(_ =>
        {
            opened = true;
            throw new InvalidOperationException();
        }, NodeIdentity.Generate(suite).Sigil, Network, suite, _ => Task.FromResult(false)));
        Assert.False(opened);
    }

    [Fact]
    public async Task GatheredOfferAndAnswer_TravelOnlyToTheReservedTarget()
    {
        await using var f = new Fixture(difficulty: 8);
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        await using var requester = await f.Connect();
        var requesting = requester.RequestAsync(reservation.Handle, Description(), f.Token);
        var incoming = await reservation.ReceiveAsync(f.Token);
        Assert.Equal((ushort)12345, incoming.Offer.Candidates[0].Port);
        await reservation.AnswerAsync(incoming, Description(23456), f.Token);
        Assert.Equal((ushort)23456, (await requesting)!.Candidates[0].Port);
        Assert.Equal(1, f.Broker.ReservationCount);
    }

    [Fact]
    public async Task TargetCanRefuse_AndKeepItsReservation()
    {
        await using var f = new Fixture();
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        for (var i = 0; i < 2; i++)
        {
            await using var requester = await f.Connect();
            var requesting = requester.RequestAsync(reservation.Handle, Description(), f.Token);
            await reservation.AnswerAsync(await reservation.ReceiveAsync(f.Token), null, f.Token);
            Assert.Null(await requesting);
        }
    }

    [Fact]
    public async Task PendingQuota_LeavesTheExistingExchangeIntact()
    {
        await using var f = new Fixture(pending: 1);
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        await using var first = await f.Connect();
        var requesting = first.RequestAsync(reservation.Handle, Description(), f.Token);
        var incoming = await reservation.ReceiveAsync(f.Token);
        await using var second = await f.Connect();
        Assert.Null(await second.RequestAsync(reservation.Handle, Description(), f.Token));
        await reservation.AnswerAsync(incoming, Description(), f.Token);
        Assert.NotNull(await requesting);
    }

    [Fact]
    public async Task UnknownHandle_AndUnpaidOffer_DoNotNotifyATarget()
    {
        await using var f = new Fixture(difficulty: 8);
        await using var requester = await f.Connect();
        Assert.Null(await requester.RequestAsync(new byte[32], Description(), f.Token));
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        await using var raw = await f.Raw();
        await CourierBroker.Send(raw, new(CourierVerb.Request, Handle: reservation.Handle, Description: Description(), Tribute: []), f.Token);
        Assert.Equal(CourierStatus.Refused, (await CourierBroker.Receive(raw, f.Token)).Status);
        using var shortWait = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reservation.ReceiveAsync(shortWait.Token));
    }

    [Fact]
    public async Task ReservationProof_CannotBeReplayedOnAnotherNoiseConnection()
    {
        await using var f = new Fixture();
        await using var original = await f.Raw();
        var key = f.Suite.GenerateSeal();
        var handle = CourierProtocol.Handle(key.PublicKey);
        var signature = f.Suite.CreateSigner(key.PrivateKey).Sign(CourierProtocol.ReservationSubject(original.HandshakeHash.Span, handle));
        var frame = new CourierFrame(CourierVerb.Reserve, Handle: handle, Key: key.PublicKey, Signature: signature);
        await using var other = await f.Raw();
        await CourierBroker.Send(other, frame, f.Token);
        Assert.Equal(CourierStatus.Refused, (await CourierBroker.Receive(other, f.Token)).Status);
        await CourierBroker.Send(original, frame, f.Token);
        Assert.Equal(CourierStatus.Ok, (await CourierBroker.Receive(original, f.Token)).Status);
    }

    [Fact]
    public async Task WrongBrokerKey_IsRejected()
    {
        await using var f = new Fixture();
        await Assert.ThrowsAsync<NoiseConjunctionException>(() => f.Connect(NodeIdentity.Generate(f.Suite).Sigil));
    }

    [Fact]
    public async Task IdleReservation_IsRemoved()
    {
        await using var f = new Fixture(idle: TimeSpan.FromMilliseconds(150));
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        await Assert.ThrowsAsync<EndOfStreamException>(() => reservation.ReceiveAsync(f.Token));
        Assert.Equal(0, f.Broker.ReservationCount);
    }

    [Fact]
    public async Task LateAnswerAfterTimeout_DoesNotDestroyTheReservation()
    {
        await using var f = new Fixture(pending: 1, requestTimeout: TimeSpan.FromMilliseconds(500));
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        await using var first = await f.Connect();
        var old = first.RequestAsync(reservation.Handle, Description(), f.Token);
        var incoming = await reservation.ReceiveAsync(f.Token);
        await Assert.ThrowsAsync<EndOfStreamException>(() => old);
        await reservation.AnswerAsync(incoming, Description(), f.Token);
        await using var second = await f.Connect();
        var fresh = second.RequestAsync(reservation.Handle, Description(), f.Token);
        await reservation.AnswerAsync(await reservation.ReceiveAsync(f.Token), Description(), f.Token);
        Assert.NotNull(await fresh);
    }

    [Fact]
    public async Task ANodeThatHostsAShrine_ServesCourierOnTheSameEndpoint()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var webRtc = new WebRtcAdmissionTests.FakeWebRtcTransport();
        await using var node = await CupriNode.CreateAsync(new()
        {
            Concordium = Network.Value,
            EnableOverlayGossip = false,
            WebRtcTransport = webRtc,
            EnableCourier = true,
            CourierOptions = new() { RequiredTributeDifficulty = 0 },
        }, cts.Token);
        var signet = Signet.Generate(node.Suite);
        node.HostShrine(signet, new DelegateOracleHandler(_ => OracleResponse.Text("site")));

        // One endpoint, two links: the Courier one names no Shrine and carries no referrals.
        var ordinaryLink = node.Intone(TimeSpan.FromMinutes(5), DateTimeOffset.UtcNow, signet);
        var courierLink = node.IntoneCourier(TimeSpan.FromMinutes(5), DateTimeOffset.UtcNow);
        Assert.Equal(ordinaryLink.WebRtc!.Port, courierLink.WebRtc!.Port);
        Assert.Null(courierLink.Shrine);
        Assert.Empty(courierLink.Litany);

        // A Courier caller names the node; the endpoint answers as the node and hands the session to the broker.
        await using var coordinator = await CourierClient.ConnectAsync(_ => Task.FromResult<Vessel.IVessel>(webRtc.Open(IPAddress.Loopback)),
            courierLink.InviterSigil, Network, node.Suite, _ => Task.FromResult(true), cts.Token);
        await using var reserved = await coordinator.ReserveAsync(cts.Token);

        // A Pilgrim on the same endpoint still reaches the Shrine.
        await using var visit = await Pilgrimage.OverVesselAsync(webRtc.Open(IPAddress.Loopback), signet.Sigil,
            Network, node.Suite, enableToll: true, cts.Token);
        Assert.Equal("site"u8.ToArray(), (await visit.ConsultAsync(OracleRequest.Get("/"), cts.Token)).Body);
    }

    [Fact]
    public async Task ANodeWithNoShrine_ServesCourierOverWebRtcAndOverItsListener()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var webRtc = new WebRtcAdmissionTests.FakeWebRtcTransport();
        await using var node = await CupriNode.CreateAsync(new()
        {
            Concordium = Network.Value,
            EnableOverlayGossip = false,
            WebRtcTransport = webRtc,
            EnableCourier = true,
            CourierOptions = new() { RequiredTributeDifficulty = 0 },
        }, cts.Token);

        // A target reserves over the WebRTC endpoint; a requester reaches it over the node's ordinary listener.
        await using var target = await CourierClient.ConnectAsync(_ => Task.FromResult<Vessel.IVessel>(webRtc.Open(IPAddress.Loopback)),
            node.Identity.Sigil, Network, node.Suite, _ => Task.FromResult(true), cts.Token);
        await using var reservation = await target.ReserveAsync(cts.Token);

        var port = ((IPEndPoint)node.LocalEndPoint).Port;
        await using var requester = await CourierClient.ConnectAsync(
            async ct => await Vessel.TcpVessel.ConnectAsync("127.0.0.1", port, cancellationToken: ct),
            node.Identity.Sigil, Network, node.Suite, _ => Task.FromResult(true), cts.Token);
        var negotiating = requester.RequestAsync(reservation.Handle, Description(), cts.Token);
        await reservation.AnswerAsync(await reservation.ReceiveAsync(cts.Token), Description(), cts.Token);
        Assert.NotNull(await negotiating);
    }

    [Fact]
    public async Task ANodeThatDoesNotCoordinate_DropsACourierSession()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var webRtc = new WebRtcAdmissionTests.FakeWebRtcTransport();
        await using var node = await CupriNode.CreateAsync(new()
        {
            Concordium = Network.Value,
            EnableOverlayGossip = false,
            WebRtcTransport = webRtc,
        }, cts.Token);

        Assert.Throws<InvalidOperationException>(() => node.IntoneCourier(TimeSpan.FromMinutes(5), DateTimeOffset.UtcNow));
        await Assert.ThrowsAnyAsync<Exception>(() => CourierClient.ConnectAsync(
            _ => Task.FromResult<Vessel.IVessel>(webRtc.Open(IPAddress.Loopback)),
            node.Identity.Sigil, Network, node.Suite, _ => Task.FromResult(true), cts.Token));
    }

    [Fact]
    public async Task AnUnpaidReservation_IsRefused()
    {
        await using var f = new Fixture(difficulty: 8);
        await using var raw = await f.Raw();
        var key = f.Suite.GenerateSeal();
        var handle = CourierProtocol.Handle(key.PublicKey);
        var signature = f.Suite.CreateSigner(key.PrivateKey).Sign(CourierProtocol.ReservationSubject(raw.HandshakeHash.Span, handle));

        // A correct proof of the handle, and no Tribute: holding a slot costs work.
        await CourierBroker.Send(raw, new(CourierVerb.Reserve, Handle: handle, Key: key.PublicKey, Signature: signature, Tribute: []), f.Token);
        Assert.Equal(CourierStatus.Refused, (await CourierBroker.Receive(raw, f.Token)).Status);
        Assert.Equal(0, f.Broker.ReservationCount);

        // The client pays it.
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        Assert.Equal(1, f.Broker.ReservationCount);
    }

    [Fact]
    public async Task CourierEndpoint_EnforcesTheNodeSubnetFence()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var courier = new WebRtcAdmissionTests.FakeWebRtcTransport();
        await using var node = await CupriNode.CreateAsync(new()
        {
            Concordium = Network.Value,
            EnableOverlayGossip = false,
            WebRtcTransport = courier,
            EnableCourier = true,
            DeniedSubnets = ["203.0.113.0/24"],
        }, cts.Token);
        await using var denied = courier.Open(IPAddress.Parse("203.0.113.10"));
        Assert.Null(await denied.ReceiveAsync(cts.Token));
    }

    [Fact]
    public async Task CourierConnections_AreBoundedBeforeTheNoiseHandshake()
    {
        await using var f = new Fixture(connections: 1);
        await using var first = await f.Connect();
        await Assert.ThrowsAsync<NoiseConjunctionException>(() => f.Connect());
        Assert.Equal(1, f.Broker.ConnectionCount);
    }

    [Fact]
    public async Task DirectCuprinetSession_ContinuesAfterTheBrokerStops()
    {
        await using var f = new Fixture();
        await using var target = await f.Connect();
        await using var reservation = await target.ReserveAsync(f.Token);
        await using var requester = await f.Connect();
        var negotiating = requester.RequestAsync(reservation.Handle, Description(), f.Token);
        await reservation.AnswerAsync(await reservation.ReceiveAsync(f.Token), Description(), f.Token);
        Assert.NotNull(await negotiating);

        // The channel pair stands in for browser ICE. The direct Cuprinet handshake is real.
        var (a, b) = PairChannel.Create();
        var host = NodeIdentity.Generate(f.Suite);
        var guest = NodeIdentity.Generate(f.Suite);
        var accepting = NoiseConjunction.AcceptAsync(new Vessel.DataChannelVessel(a), host, Network, f.Suite, f.Token);
        var joining = await NoiseConjunction.InitiateAsync(new Vessel.DataChannelVessel(b), guest, Network, f.Suite,
            expectedPeer: host.Sigil, cancellationToken: f.Token);
        var accepted = await accepting;
        await using var hostVessel = accepted.Vessel;
        await using var guestVessel = joining.Vessel;
        Assert.True(Watchword.TryParse("CourierTest#AAAAAAAAAAAAAAAAAAAAAA", out var watchword));
        var keys = ArcanumKeys.Derive(watchword, f.Suite);
        var now = DateTimeOffset.UtcNow;
        var hostConsecration = ConsecrationHandshake.AcceptAsync(hostVessel, keys, host.Sigil, guest.Sigil, now, f.Suite, cancellationToken: f.Token);
        var guestKeys = await ConsecrationHandshake.InitiateAsync(guestVessel, keys, guest.Sigil, host.Sigil, now, f.Suite, cancellationToken: f.Token);
        var hostKeys = await hostConsecration;
        await f.StopBroker();
        using var afterStop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var sending = new ConduitSession(new Vessel.VesselStreamChannel(guestVessel, ConduitSession.DataStream),
            guestKeys.SessionKey, f.Suite, VeilRole.Initiator, new(guest.Seal.PublicKey, guest.Seal.PrivateKey), requireAuthor: true);
        var receiving = new ConduitSession(new Vessel.VesselStreamChannel(hostVessel, ConduitSession.DataStream),
            hostKeys.SessionKey, f.Suite, VeilRole.Responder, requireAuthor: true);
        foreach (var size in new[] { 64, 256, 1024 })
        {
            var payload = new byte[size];
            Random.Shared.NextBytes(payload);
            await sending.SendAsync(new() { ProtocolId = 1, SchemaVersion = 1, Flags = 0, Payload = payload }, afterStop.Token);
            Assert.Equal(payload, (await receiving.ReceiveAsync(afterStop.Token))!.Payload);
            output.WriteLine($"{size} application bytes -> {b.LastMessageBytes} DataChannel bytes (signed Arcanum Conduit, no padding).");
        }
        Assert.Equal(0, f.Broker.ConnectionCount);
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(15));
        private readonly List<Task> _connections = new();
        public ICryptoSuite Suite { get; } = CryptoSuites.Secure();
        public NodeIdentity Identity { get; }
        public CourierBroker Broker { get; }
        public CancellationToken Token => _stop.Token;
        public Fixture(int difficulty = 0, int pending = 4, TimeSpan? idle = null,
            TimeSpan? requestTimeout = null, int connections = 128)
        {
            Identity = NodeIdentity.Generate(Suite);
            Broker = new(new()
            {
                RequiredTributeDifficulty = difficulty,
                MaxPendingPerReservation = pending,
                MaxConnections = connections,
                RequestTimeout = requestTimeout ?? TimeSpan.FromSeconds(30),
                ReservationIdleTimeout = idle ?? TimeSpan.FromSeconds(5)
            });
        }
        private Task<Vessel.IVessel> Open(CancellationToken ct)
        {
            var (a, b) = PairChannel.Create();
            _connections.Add(Broker.AcceptAsync(new Vessel.DataChannelVessel(a), Identity, Network, Suite, Token));
            return Task.FromResult<Vessel.IVessel>(new Vessel.DataChannelVessel(b));
        }
        public Task<CourierClient> Connect(Sigil? expected = null) => CourierClient.ConnectAsync(Open, expected ?? Identity.Sigil,
            Network, Suite, _ => Task.FromResult(true), Token);
        public async Task<NoiseVessel> Raw()
        {
            var raw = await Open(Token);
            await Toll.SolveAsync(raw, Token);
            var paired = await NoiseConjunction.InitiateAsync(raw, NodeIdentity.Generate(Suite), Network, Suite,
                expectedPeer: Identity.Sigil, cancellationToken: Token);
            await paired.Vessel.SendAsync(CourierProtocol.Stream, new[] { CourierBroker.SessionKind }, Token);
            Assert.Equal(CourierVerb.Hello, (await CourierBroker.Receive(paired.Vessel, Token)).Verb);
            return paired.Vessel;
        }
        public async Task StopBroker()
        {
            await _stop.CancelAsync();
            await Task.WhenAll(_connections).WaitAsync(TimeSpan.FromSeconds(5));
        }
        public async ValueTask DisposeAsync() { await StopBroker(); _stop.Dispose(); }
    }

    internal sealed class PairChannel(Channel<byte[]> input, Channel<byte[]> output) : Vessel.IDataChannel
    {
        public EndPoint? RemoteEndPoint => null;
        public EndPoint? LocalEndPoint => null;
        public int MessageLimit { get; set; } = 262144;
        public int MaxMessageBytes => MessageLimit;
        public int LastMessageBytes { get; private set; }
        public static (PairChannel, PairChannel) Create()
        {
            var a = Channel.CreateUnbounded<byte[]>();
            var b = Channel.CreateUnbounded<byte[]>();
            return (new(a, b), new(b, a));
        }
        public ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
        {
            LastMessageBytes = message.Length;
            return output.Writer.WriteAsync(message.ToArray(), cancellationToken);
        }
        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            try { return await input.Reader.ReadAsync(cancellationToken); }
            catch (ChannelClosedException) { return null; }
        }
        public ValueTask DisposeAsync() { output.Writer.TryComplete(); return ValueTask.CompletedTask; }
    }
}
