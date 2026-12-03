using System.Net;
using System.Net.Sockets;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Core;
using CupriNet.Marks;

namespace CupriNet.Traversal;

/// <summary>A peer discovered on the local network: its identity plus a directly-dialable endpoint.</summary>
public sealed record DiscoveredNode(Sigil Sigil, IPEndPoint Endpoint)
{
    /// <summary>The reachable endpoint as a Host beacon.</summary>
    public Beacon ToBeacon() => new(EndpointKind.Host, Endpoint.Address.ToString(), Endpoint.Port);
}

/// <summary>
/// UDP-based local-network discovery. A node announces a <see cref="LanPresence"/> to one or more targets (a
/// broadcast/multicast address in production, or specific peers in tests); receivers check the network and the
/// age, ignore their own announcements, and learn a dialable endpoint from the datagram's source address plus the
/// advertised listen port. Nothing here is authenticated: whoever dials a discovered peer pins its Sigil in the
/// Conjunction. Discovery is Layer-1 only.
/// </summary>
public sealed class LanDiscovery : IDisposable
{
    /// <summary>How far a presence's issue time may be from now before it is treated as stale/replayed. The announce
    /// interval is a few seconds, so this is generous for clock skew and propagation while bounding replay reuse.</summary>
    public static readonly TimeSpan MaxPresenceAge = TimeSpan.FromSeconds(120);

    private readonly NodeIdentity _identity;
    private readonly Concordium _network;
    private readonly IReadOnlyList<IPEndPoint> _announceTargets;
    private readonly UdpClient _udp;

    public LanDiscovery(NodeIdentity identity, Concordium network, ICryptoSuite suite, IPEndPoint bindEndpoint, IReadOnlyList<IPEndPoint> announceTargets)
    {
        _identity = identity ?? throw new ArgumentNullException(nameof(identity));
        _network = network;
        ArgumentNullException.ThrowIfNull(suite);
        _announceTargets = announceTargets ?? throw new ArgumentNullException(nameof(announceTargets));
        ArgumentNullException.ThrowIfNull(bindEndpoint);

        _udp = new UdpClient(AddressFamily.InterNetwork) { EnableBroadcast = true };
        _udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _udp.Client.Bind(bindEndpoint);
    }

    /// <summary>The bound local endpoint (reflects the OS-assigned port when 0 was requested).</summary>
    public IPEndPoint LocalEndPoint => (IPEndPoint)_udp.Client.LocalEndPoint!;

    /// <summary>Announces this node's presence, advertising the TCP port it accepts Vessels on.</summary>
    public async Task AnnounceAsync(int listenPort, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        var datagram = LanPresenceCodec.Encode(LanPresence.Create(_identity.Sigil, _network, listenPort, now));
        foreach (var target in _announceTargets)
            await _udp.SendAsync(datagram, target, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Receives the next valid presence from another node on this network.</summary>
    public async Task<DiscoveredNode> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            var result = await _udp.ReceiveAsync(cancellationToken).ConfigureAwait(false);

            LanPresence presence;
            try
            {
                presence = LanPresenceCodec.Decode(result.Buffer);
            }
            catch (CodexFormatException)
            {
                continue; // malformed datagram
            }

            if (!CupriMarks.Accepts(CupriMarks.LanPresence, presence.Version))
                continue; // a version this build can't speak (too new / superseded) — ignore, don't crash the loop
            if (presence.Network != _network)
                continue;

            // Freshness: ignore a stale or future-dated presence, so an old announcement is not acted on for ever.
            // It is no defence against a forged one, and is not meant to be: the endpoint is taken from the datagram
            // source, so anyone on the network can point a Sigil at an address. A dial verifies the Sigil over the
            // Conjunction, so that is a reachability nuisance, not impersonation.
            var skew = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(presence.IssuedAtUnix);
            if (skew > MaxPresenceAge || skew < -MaxPresenceAge)
                continue;

            var sigil = presence.Sigil;
            if (sigil == _identity.Sigil)
                continue; // ignore our own announcements

            var endpoint = new IPEndPoint(result.RemoteEndPoint.Address, presence.ListenPort);
            return new DiscoveredNode(sigil, endpoint);
        }
    }

    public void Dispose() => _udp.Dispose();
}
