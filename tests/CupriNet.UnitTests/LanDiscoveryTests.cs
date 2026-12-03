using System.Net;
using CupriNet.Abstractions;
using CupriNet.Core;
using CupriNet.Traversal;
using Xunit;

namespace CupriNet.UnitTests;

public class LanDiscoveryTests
{
    private static readonly Concordium Network = new("example.chat");
    // Real time: LAN presences carry a freshness window, so announcements must be current to be accepted.
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    [Fact]
    public void Presence_Codec_RoundTrips_InOneSmallDatagram()
    {
        var suite = CryptoSuites.Secure();
        var identity = NodeIdentity.Generate(suite);
        var presence = LanPresence.Create(identity.Sigil, Network, listenPort: 43820, Now);

        var datagram = LanPresenceCodec.Encode(presence);
        Assert.True(datagram.Length < 128, $"{datagram.Length} bytes"); // one packet on any link; a signed one was kilobytes

        var decoded = LanPresenceCodec.Decode(datagram);
        Assert.Equal(3, decoded.Version);
        Assert.Equal(identity.Sigil, decoded.Sigil);
        Assert.Equal(43820, decoded.ListenPort);
        Assert.Equal(Network, decoded.Network);

        Assert.Throws<CupriNet.Codex.CodexFormatException>(() => LanPresenceCodec.Decode(datagram.AsSpan(0, datagram.Length - 9)));
    }

    [Fact]
    public async Task Announce_IsDiscovered_WithDialableEndpoint()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        var suite = CryptoSuites.Secure();

        var announcerIdentity = NodeIdentity.Generate(suite);
        var listenerIdentity = NodeIdentity.Generate(suite);

        using var listener = new LanDiscovery(listenerIdentity, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), []);
        var listenerEndpoint = listener.LocalEndPoint;

        using var announcer = new LanDiscovery(announcerIdentity, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), [listenerEndpoint]);

        const int advertisedTcpPort = 43820;
        await announcer.AnnounceAsync(advertisedTcpPort, Now, ct);

        var discovered = await listener.ReceiveAsync(ct);
        Assert.Equal(announcerIdentity.Sigil, discovered.Sigil);
        Assert.Equal(IPAddress.Loopback, discovered.Endpoint.Address);
        Assert.Equal(advertisedTcpPort, discovered.Endpoint.Port); // dialable: source IP + advertised port
        Assert.Equal(EndpointKind.Host, discovered.ToBeacon().Kind);
    }

    [Fact]
    public async Task Discovery_IgnoresOwnAnnouncements_And_ForeignNetworks()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        var suite = CryptoSuites.Secure();

        var listenerIdentity = NodeIdentity.Generate(suite);
        var peerIdentity = NodeIdentity.Generate(suite);

        using var listener = new LanDiscovery(listenerIdentity, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), []);
        var listenerEndpoint = listener.LocalEndPoint;

        // A self-announcer (same identity as the listener) and a foreign-network peer both send first...
        using var selfEcho = new LanDiscovery(listenerIdentity, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), [listenerEndpoint]);
        using var foreign = new LanDiscovery(peerIdentity, new Concordium("other.net"), suite, new IPEndPoint(IPAddress.Loopback, 0), [listenerEndpoint]);
        using var genuine = new LanDiscovery(peerIdentity, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), [listenerEndpoint]);

        await selfEcho.AnnounceAsync(1111, Now, ct);
        await foreign.AnnounceAsync(2222, Now, ct);
        await genuine.AnnounceAsync(3333, Now, ct);

        // ...only the genuine, same-network, non-self announcement is returned.
        var discovered = await listener.ReceiveAsync(ct);
        Assert.Equal(peerIdentity.Sigil, discovered.Sigil);
        Assert.Equal(3333, discovered.Endpoint.Port);
    }

    [Fact]
    public async Task Discovery_IgnoresStalePresence()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        var suite = CryptoSuites.Secure();

        var listenerIdentity = NodeIdentity.Generate(suite);
        var staleId = NodeIdentity.Generate(suite);
        var freshId = NodeIdentity.Generate(suite);

        using var listener = new LanDiscovery(listenerIdentity, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), []);
        var listenerEndpoint = listener.LocalEndPoint;

        using var stale = new LanDiscovery(staleId, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), [listenerEndpoint]);
        using var fresh = new LanDiscovery(freshId, Network, suite, new IPEndPoint(IPAddress.Loopback, 0), [listenerEndpoint]);

        // A replayed/old announcement (well outside the freshness window) must be skipped; a current one is returned.
        await stale.AnnounceAsync(1111, Now - LanDiscovery.MaxPresenceAge - TimeSpan.FromMinutes(5), ct);
        await fresh.AnnounceAsync(2222, Now, ct);

        var discovered = await listener.ReceiveAsync(ct);
        Assert.Equal(freshId.Sigil, discovered.Sigil);
        Assert.Equal(2222, discovered.Endpoint.Port);
    }
}
