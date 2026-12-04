using System.Net;
using System.Threading.Channels;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Alembic.BouncyCastle;
using CupriNet.Arcanum;
using CupriNet.Concordance;
using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Persistence;
using CupriNet.Rites;
using CupriNet.Traversal;
using CupriNet.Vessel;
using VesselSession = CupriNet.Vessel.Vessel;

namespace CupriNet.Hosting;

/// <summary>Thrown when a node operation fails (invalid Intonation, no dialable endpoint, etc.).</summary>
public sealed class CupriNodeException(string message) : Exception(message);

/// <summary>
/// The public entry point to CupriNet: one object that ties identity + persistence, the Vessel transport,
/// Conjunction pairing, the Concordance overlay, and the Arcanum/rite layers together. Mint an Intonation
/// to invite a peer, Conjoin to an Intonation to pair, then Consecrate a channel to exchange messages.
/// </summary>
public sealed partial class CupriNode : IAsyncDisposable
{
    /// <summary>Maximum time a transport handshake (Noise + identity binding + reflexion) may take.</summary>
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(30);

    private readonly CupriNodeOptions _options;
    private readonly VesselListener _listener;
    private readonly string _advertiseHost;
    private readonly byte[] _tollSecret = Toll.NewSecret();
    private readonly ISecretStore _secretStore;
    private readonly CancellationTokenSource _lifetime = new();

    // Inbound handshakes run off the accept loop, bounded by a slot semaphore; completed channel pairings are
    // handed to AcceptAsync callers through this bounded queue. This keeps one slow peer from stalling accept.
    private readonly SemaphoreSlim _handshakeSlots;
    private readonly Channel<PairedPeer> _accepted =
        Channel.CreateBounded<PairedPeer>(new BoundedChannelOptions(128) { FullMode = BoundedChannelFullMode.Wait });

    // Allow/deny subnet fencing (private CupriNet / LAN-only). Not applied in Tor-only mode (onion peers have no IP).
    private readonly AddressPolicy _addressPolicy;

    private CupriNode(CupriNodeOptions options, ICryptoSuite suite, NodeIdentity identity, VesselListener listener, ISecretStore secretStore)
    {
        _options = options;
        Suite = suite;
        Identity = identity;
        _listener = listener;
        _secretStore = secretStore;
        Network = new Concordium(options.Concordium);
        Constellation = new Constellation();
        _handshakeSlots = new SemaphoreSlim(Math.Max(1, options.MaxConcurrentHandshakes));
        _addressPolicy = AddressPolicy.Parse(options.AllowedSubnets, options.DeniedSubnets);
        _advertiseHost = options.ListenAddress.Equals(IPAddress.Any) ? "127.0.0.1" : options.ListenAddress.ToString();
    }

    /// <summary>This node's long-term identity.</summary>
    public NodeIdentity Identity { get; }

    /// <summary>The network this node belongs to.</summary>
    public Concordium Network { get; }

    /// <summary>The crypto suite in use.</summary>
    public ICryptoSuite Suite { get; }

    /// <summary>This node's view of the overlay.</summary>
    public Constellation Constellation { get; }

    /// <summary>Reflexive-endpoint observations gathered from peers during pairing.</summary>
    public ReflexiveObserver ReflexiveObserver { get; } = new();

    /// <summary>The bound local endpoint (reflects the OS-assigned port when 0 was requested).</summary>
    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    /// <summary>Creates and starts a node: sets up crypto and persistence, loads/creates identity, starts listening.</summary>
    public static async Task<CupriNode> CreateAsync(CupriNodeOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Concordium);

        // Cold-start decision, baked in: Tor needs entry guards that survive restart (reselecting them each run
        // is a deanonymization risk), so it is incompatible with a cold start (no/in-memory store).
        if (options.OnionTransport is not null && options.SecretStore is null or InMemorySecretStore)
            throw new CupriNodeException(
                "Tor (OnionTransport) requires a durable SecretStore: entry guards must survive restart, and " +
                "reselecting them each run deanonymizes you. Provide a persistent SecretStore, or disable Tor.");

        // Strict Tor-only mode needs an onion transport — there is no clearnet path to fall back to.
        if (options.Mode == ReachabilityMode.TorOnly && options.OnionTransport is null)
            throw new CupriNodeException("ReachabilityMode.TorOnly requires an OnionTransport (there is no clearnet path in this mode).");

        var suite = options.Suite ?? new BouncyCastleSuite();

        // An insecure suite (the Simulacrum) exists to exercise codecs and seams in tests, and stops there. A node
        // would refuse to handshake with it anyway — but only after minting links, records and adverts "signed"
        // with nothing, so it is refused before there is a node at all.
        if (!suite.IsSecure)
            throw new CupriNodeException(
                $"The crypto suite '{suite.Name}' provides no security and cannot run a node. It is for tests of the codecs and seams only.");

        if (options.RequiredTributeDifficulty > CupriNet.Concordance.Tribute.MaxDifficulty)
            throw new CupriNodeException(
                $"RequiredTributeDifficulty is {options.RequiredTributeDifficulty}, above the protocol ceiling of " +
                $"{CupriNet.Concordance.Tribute.MaxDifficulty} bits. No publisher will grind past the ceiling, so a higher " +
                "requirement could only be met by treating it as the ceiling — set it to the ceiling or lower.");

        if (options.RequiredFerrymanTributeDifficulty > CupriNet.Concordance.Tribute.MaxDifficulty)
            throw new CupriNodeException(
                $"RequiredFerrymanTributeDifficulty is {options.RequiredFerrymanTributeDifficulty}, above the protocol ceiling of " +
                $"{CupriNet.Concordance.Tribute.MaxDifficulty} bits. No requester will grind past the ceiling — set it to the ceiling or lower.");

        var secretStore = options.SecretStore ?? new InMemorySecretStore();
        var identity = await new IdentityStore(secretStore).LoadOrCreateAsync(suite, cancellationToken).ConfigureAwait(false);

        // Tor-only: bind the listener to loopback so inbound arrives ONLY via the local onion reverse-proxy —
        // never directly on a clearnet IP (which would make the node reachable on both, correlating the identity).
        var bindAddress = options.Mode == ReachabilityMode.TorOnly ? IPAddress.Loopback : options.ListenAddress;
        var listener = new VesselListener(new IPEndPoint(bindAddress, options.ListenPort));
        listener.Start();

        var node = new CupriNode(options, suite, identity, listener, secretStore);

        // Warm start: rehydrate the overlay from the local cache so we can reconnect to known nodes directly,
        // avoiding cold-start hops. Opt-in — a cold start (this off) keeps nothing about the overlay on disk.
        if (options.PersistOverlay)
        {
            await node.LoadOverlayStateAsync(secretStore, cancellationToken).ConfigureAwait(false);
            await node.LoadPageantsAsync(secretStore, cancellationToken).ConfigureAwait(false);
        }

        node.StartGossip();
        node.StartHotFuzz();
        node.StartEffigies();
        node.StartPageants();
        node.StartLanDiscovery();
        node.StartPortMapping();
        node.StartTor();
        node.StartWebRtc();
        node.StartCourier();
        node.StartAcceptDispatch();
        return node;
    }

    /// <summary>Mints a fresh connection URL (Intonation) advertising this node's reachability and seed peers.</summary>
    public Intonation Intone(TimeSpan lifetime, DateTimeOffset now, byte[]? petition = null)
        => Intone(lifetime, now, LinkTransports.All, petition);

    /// <summary>
    /// Mints an Intonation advertising <paramref name="shrine"/> specifically — for a node hosting several, one link
    /// per site. An Intonation carries one Shrine address, so this is how a multi-Shrine host publishes more than one:
    /// a separate link for each, rather than a single link naming them all.
    ///
    /// <para>That is deliberate, and it is the same control <see cref="LinkTransports"/> gives: a node decides what a
    /// given link reveals to a given audience. One link naming several sites would tell anyone holding it that those
    /// sites are co-hosted. Separate links tell that only to someone holding <em>both</em> — and whether that matters
    /// is the host's call, not the library's.</para>
    ///
    /// <para>Naming a Shrine here is itself the opt-in, so <c>advertiseInLink</c> need not be set for it; that flag
    /// governs what a link minted <em>without</em> a Shrine named carries. The usual caveat stands either way:
    /// advertising ties the site to this node's overlay Sigil, so a site meant to be unlinkable from the node should
    /// be shared out-of-band instead.</para>
    /// </summary>
    /// <param name="shrine">A Shrine this node hosts. Pass null to fall back to the advertise-flagged one, if any.</param>
    public Intonation Intone(
        TimeSpan lifetime, DateTimeOffset now, Signet shrine, LinkTransports transports = LinkTransports.All,
        byte[]? petition = null)
    {
        ArgumentNullException.ThrowIfNull(shrine);
        if (!HostsShrine(shrine))
            throw new InvalidOperationException(
                $"This node does not host {shrine.Address}. A link may only advertise a Shrine the node actually " +
                "serves — otherwise it points visitors at a site that will refuse them.");
        return Intone(lifetime, now, transports, petition, shrine.Sigil);
    }

    /// <summary>
    /// Mints a fresh Intonation restricted to a transport class. <see cref="LinkTransports.ClearnetOnly"/> and
    /// <see cref="LinkTransports.OnionOnly"/> let a dual-stack node hand out a link that reveals only its clearnet
    /// address or only its <c>.onion</c> — e.g. so a visitor reaching a status page over Tor is never shown the IP.
    /// </summary>
    public Intonation Intone(TimeSpan lifetime, DateTimeOffset now, LinkTransports transports, byte[]? petition = null)
        => Intone(lifetime, now, transports, petition, shrineOverride: null);

    /// <summary>The addresses a link to this node carries, for the transports asked for.</summary>
    private List<Beacon> LinkBeacons(LinkTransports transports)
    {
        List<Beacon> beacons;
        if (_options.Mode == ReachabilityMode.TorOnly)
        {
            // Anonymity: advertise ONLY the onion address — never a clearnet beacon that would tie it to an IP.
            beacons = _onionBeacon is not null ? [_onionBeacon] : [];
        }
        else
        {
            beacons = new List<Beacon>(_options.AdvertisedBeacons ?? [new Beacon(EndpointKind.Host, _advertiseHost, LocalEndPoint.Port)]);
            // Include externally-reachable candidates: reflexive address, any NAT-PMP-mapped port, and our onion.
            foreach (var mapped in new[] { ReflexiveObserver.MappedBeacon(), _mappedBeacon, _onionBeacon })
                if (mapped is not null && !beacons.Any(b => b.Kind == mapped.Kind && b.Host == mapped.Host && b.Port == mapped.Port))
                    beacons.Add(mapped);
            beacons = RemoteFacingBeacons(beacons); // don't leak a private/LAN address to whoever gets this link
        }

        // Restrict to the requested transport class (a dual-stack node can hand out clearnet-only / onion-only links).
        return transports switch
        {
            LinkTransports.ClearnetOnly => beacons.Where(b => b.Kind != EndpointKind.Onion).ToList(),
            LinkTransports.OnionOnly => beacons.Where(b => b.Kind == EndpointKind.Onion).ToList(),
            _ => beacons,
        };
    }

    /// <summary>
    /// A short link to this node: its Sigil and addresses, small enough for a QR code. See <see cref="Summons"/>
    /// for what it leaves out against <see cref="Intone(TimeSpan, DateTimeOffset, byte[])"/>.
    /// </summary>
    public Summons Summon(LinkTransports transports = LinkTransports.All)
        => new()
        {
            Network = Network,
            Sigil = Identity.Sigil,
            Beacons = LinkBeacons(transports).Take(Summons.MaxBeacons).ToList(),
            // As on an Intonation: an onion-only link names no address a browser could dial.
            WebRtc = transports == LinkTransports.OnionOnly ? null : WebRtcEndpointToAdvertise,
        };

    /// <summary>Renders <see cref="Summon(LinkTransports)"/> as its <c>cuprinet://summon/…</c> URL.</summary>
    public string SummonUri(LinkTransports transports = LinkTransports.All) => Summon(transports).ToUri();

    /// <summary>
    /// A short link to a Shrine this node hosts: the site's address and where it is served, small enough for a QR
    /// code. It names the Shrine and <b>not this node</b>, so handing it out ties the two together no more than
    /// the addresses in it already do. One link per site, for a node hosting several.
    ///
    /// <para>A Shrine need not be a site. <paramref name="service"/> is the application's own name for what this
    /// one serves (see <see cref="Summons.Service"/>), and anything more it wants in the link goes in
    /// <see cref="Summons.Extras"/>: <c>node.Summon(signet, service: "lobby") with { Extras = [...] }</c>.</para>
    ///
    /// <para>Each address carries the port of <see cref="ListenForPilgrims"/>, or 0 when Pilgrims are not served
    /// over TCP; a browser needs only the host, and dials the WebRTC endpoint there. An onion address is left out:
    /// the onion service forwards to the node's own port, which answers as the node and not as the Shrine.</para>
    /// </summary>
    public Summons Summon(Signet shrine, LinkTransports transports = LinkTransports.All, string? service = null)
    {
        ArgumentNullException.ThrowIfNull(shrine);
        if (!HostsShrine(shrine))
            throw new InvalidOperationException("This node does not host that Shrine; call HostShrine first.");

        var port = ShrineEndPoint?.Port ?? 0;
        var beacons = LinkBeacons(transports)
            .Where(b => b.Kind != EndpointKind.Onion)
            .Select(b => new Beacon(EndpointKind.Manual, b.Host, port))
            .Distinct()
            .Take(Summons.MaxBeacons)
            .ToList();

        return new Summons
        {
            Network = Network,
            Kind = SummonsKind.Shrine,
            Sigil = shrine.Sigil,
            Beacons = beacons,
            WebRtc = transports == LinkTransports.OnionOnly ? null : WebRtcEndpointToAdvertise,
            Service = service,
        };
    }

    /// <summary>Renders <see cref="Summon(Signet, LinkTransports, string)"/> as its <c>cuprinet://summon/…</c> URL.</summary>
    public string SummonUri(Signet shrine, LinkTransports transports = LinkTransports.All, string? service = null)
        => Summon(shrine, transports, service).ToUri();

    private Intonation Intone(
        TimeSpan lifetime, DateTimeOffset now, LinkTransports transports, byte[]? petition, Sigil? shrineOverride)
    {
        var beacons = LinkBeacons(transports);

        var litany = Constellation.Sample(IntonationCodec.MaxLitany).Select(r => r.Sigil).ToList();

        return IntonationMint.Intone(Identity, Suite, new IntonationOptions
        {
            Network = Network,
            Beacons = beacons,
            Litany = litany,
            Lifetime = lifetime,
            Petition = petition,
            Moniker = _options.Moniker,
            // An onion-only link names no address a browser could dial, so the WebRTC block would be dead weight —
            // and its port, ICE credentials and DTLS fingerprint would tie that link to this node's clearnet ones.
            WebRtc = transports == LinkTransports.OnionOnly ? null : WebRtcEndpointToAdvertise,
            Shrine = shrineOverride ?? ShrineToAdvertise,
            RelayRoutes = RelayRoutesToAdvertise(transports),
        }, now);
    }

    /// <summary>Renders an Intonation as its <c>cuprinet://intone/…</c> URL.</summary>
    public string IntoneUri(TimeSpan lifetime, DateTimeOffset now, byte[]? petition = null)
        => IntonationUri.ToUri(Intone(lifetime, now, LinkTransports.All, petition));

    /// <summary>Renders a transport-restricted Intonation as its <c>cuprinet://intone/…</c> URL.</summary>
    public string IntoneUri(TimeSpan lifetime, DateTimeOffset now, LinkTransports transports, byte[]? petition = null)
        => IntonationUri.ToUri(Intone(lifetime, now, transports, petition));

    /// <summary>
    /// Renders a link advertising <paramref name="shrine"/> specifically — one link per site, for a node hosting
    /// several. See <see cref="Intone(TimeSpan, DateTimeOffset, Signet, LinkTransports, byte[])"/>.
    /// </summary>
    public string IntoneUri(
        TimeSpan lifetime, DateTimeOffset now, Signet shrine, LinkTransports transports = LinkTransports.All,
        byte[]? petition = null)
        => IntonationUri.ToUri(Intone(lifetime, now, shrine, transports, petition));

    /// <summary>
    /// Strips private/LAN addresses (RFC 1918, CGNAT, link-local) from beacons bound for a remote party — a link
    /// recipient or the gossiped overlay — so internal network topology is never leaked. Loopback (harmless and
    /// needed same-machine), public IPs, hostnames, and onion beacons pass through. Opt out with
    /// <see cref="CupriNodeOptions.AdvertiseLocalAddresses"/> for a LAN-only / fully-trusted deployment.
    /// </summary>
    private List<Beacon> RemoteFacingBeacons(IReadOnlyList<Beacon> beacons)
    {
        if (_options.AdvertiseLocalAddresses)
            return beacons.ToList();
        return beacons.Where(b =>
            !IPAddress.TryParse(b.Host, out var ip)     // a hostname or onion address — can't classify, so keep it
            || IPAddress.IsLoopback(ip)
            || NetworkReachability.IsPubliclyRoutable(ip)).ToList();
    }

    /// <summary>Whether the subnet policy permits connecting to / accepting from this address. Always true in
    /// Tor-only mode (onion peers have no IP) and when no subnets are configured.</summary>
    private bool IsAddressAllowed(IPAddress address)
        => _options.Mode == ReachabilityMode.TorOnly || _addressPolicy.IsEmpty || _addressPolicy.IsAllowed(address);

    /// <summary>
    /// Enforces the subnet policy on a vessel the caller handed us, in either direction. The policy is a containment
    /// control — an operator restricting a node to a subnet means it should not talk outside that subnet, by any
    /// path — so it applies to a caller-owned vessel exactly as it does to one this node accepted or dialled itself.
    /// A transport with no IP endpoint (an in-memory pair) has nothing to filter on and passes, the same way
    /// <see cref="IsBeaconAllowed"/> lets an onion or hostname beacon through. A browser DataChannel does report
    /// the browser's address, so it is fenced like any other.
    /// </summary>
    private async Task EnsureAddressAllowedAsync(IVessel vessel)
    {
        if (vessel.RemoteEndPoint is not IPEndPoint remote || IsAddressAllowed(remote.Address))
            return;

        await vessel.DisposeAsync().ConfigureAwait(false);
        throw new InvalidOperationException(
            $"The address policy does not permit {remote.Address}. This node is fenced to a subnet, and that applies " +
            "to a vessel you supply as much as to one it accepts or dials itself.");
    }

    /// <summary>Whether the subnet policy permits dialing this beacon. Onion and (unresolved) hostname beacons are
    /// not IP-filtered.</summary>
    private bool IsBeaconAllowed(Beacon beacon)
        => _options.Mode == ReachabilityMode.TorOnly
           || _addressPolicy.IsEmpty
           || beacon.Kind == EndpointKind.Onion
           || !IPAddress.TryParse(beacon.Host, out var ip)
           || _addressPolicy.IsAllowed(ip);

    /// <summary>Validates an Intonation, dials one of its beacons, and completes the Conjunction pairing.</summary>
    public async Task<PairedPeer> ConjoinAsync(Intonation intonation, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(intonation);

        var validation = IntonationValidator.ValidateDocument(IntonationCodec.Encode(intonation), Network, Suite, now);
        if (!validation.IsValid)
            throw new CupriNodeException($"Intonation is not usable: {validation.Status}.");

        return await DialAndConjoinAsync(intonation.Beacons, intonation.InviterSigil, now, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Follows a <see cref="Summons"/>: dials one of its addresses and completes the Conjunction pairing, pinned to
    /// the Sigil it names. Nothing in a Summons is signed; the pin is the whole of its authentication.
    /// </summary>
    public async Task<PairedPeer> ConjoinAsync(Summons summons, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(summons);
        if (summons.Network != Network)
            throw new CupriNodeException("This link is for a different network (Concordium).");
        if (summons.Kind != SummonsKind.Node)
            throw new CupriNodeException("This link names a site (a Shrine), not a node. Visit it with PilgrimageAsync instead of pairing.");
        return await DialAndConjoinAsync(summons.Beacons, summons.Sigil, now, cancellationToken).ConfigureAwait(false);
    }

    private async Task<PairedPeer> DialAndConjoinAsync(
        IReadOnlyList<Beacon> beacons, Sigil expected, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var torOnly = _options.Mode == ReachabilityMode.TorOnly;
        // Tor-only never dials clearnet — a direct connection would expose this identity's IP. Otherwise, keep only
        // the beacons the subnet policy permits.
        var clearnet = torOnly ? [] : DialableInPriorityOrder(beacons).Where(IsBeaconAllowed).ToList(); // Host/Mapped/Manual
        var onion = beacons.FirstOrDefault(b => b.Kind == EndpointKind.Onion);

        // Refuse a clearnet-only invitation up front in Tor-only mode, with a clear reason.
        if (torOnly && onion is null)
            throw new CupriNodeException(
                "You are in Tor-only mode, but this invitation is reachable only over clearnet (a direct address). " +
                "Connecting would expose your IP, so it was refused.");

        Exception? last = null;

        // Clearnet candidates first (fast); the onion path is the slower fallback.
        foreach (var beacon in clearnet)
        {
            IVessel vessel;
            try { vessel = await DialTcpAsync(beacon, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { last = ex; continue; } // candidate unreachable — try the next
            try { return await ConjoinOverVesselAsync(vessel, expected, now, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { last = ex; } // the seam disposed the vessel; try the next candidate
        }

        // Tor path, if this node has an onion transport and the invitation offers an onion address.
        if (onion is not null && _onion is not null)
        {
            try { return await ConjoinViaOnionAsync(onion.Host, expected, now, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { last = ex; }
        }

        // Nothing connected — explain precisely why, so the user knows what to do.
        if (clearnet.Count == 0 && onion is not null && _onion is null)
            throw new CupriNodeException(
                "This invitation is reachable only over Tor (its link contains an onion address), but Tor is not " +
                "enabled on this node. Turn on Tor to connect to this peer.");
        if (clearnet.Count == 0 && onion is null)
            throw new CupriNodeException("Intonation has no dialable beacon.");
        throw new CupriNodeException($"Could not reach the inviter via any candidate: {last?.Message ?? "no reachable beacon"}.");
    }

    /// <summary>Orders a peer's beacons for dialing: LAN/host first (fastest when reachable), then external Mapped, then Manual.</summary>
    private static IReadOnlyList<Beacon> DialableInPriorityOrder(IEnumerable<Beacon> beacons)
    {
        static int Rank(EndpointKind kind) => kind switch
        {
            EndpointKind.Host => 0,
            EndpointKind.Mapped => 1,
            EndpointKind.Manual => 2,
            _ => 3,
        };
        return beacons.Where(b => b.Kind is EndpointKind.Host or EndpointKind.Mapped or EndpointKind.Manual)
            .OrderBy(b => Rank(b.Kind)).ToList();
    }

    /// <summary>
    /// Tor-only means no clearnet path at all: every route that would put this node's own address on the wire —
    /// a TCP dial, a hole punch, a relay reservation — is refused here rather than left to each caller to avoid.
    /// </summary>
    private void EnsureClearnetPermitted(string action)
    {
        if (_options.Mode == ReachabilityMode.TorOnly)
            throw new CupriNodeException($"This node is Tor-only and will not {action}: that would reveal its IP address.");
    }

    /// <summary>Dials a beacon over TCP with a bounded connect timeout, so an unreachable (e.g. off-LAN private) candidate fails fast.</summary>
    private async Task<IVessel> DialTcpAsync(Beacon beacon, CancellationToken cancellationToken)
    {
        EnsureClearnetPermitted("dial a clearnet address");
        if (!IsBeaconAllowed(beacon))
            throw new CupriNodeException($"Address {beacon.Host} is not permitted by this node's subnet policy.");
        using var timed = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timed.CancelAfter(_options.CandidateConnectTimeout);
        return await TcpVessel.ConnectAsync(beacon.Host, beacon.Port, cancellationToken: timed.Token).ConfigureAwait(false);
    }

    /// <summary>
    /// Completes an outbound channel pairing over an already-connected transport <see cref="IVessel"/> — the Toll,
    /// the Noise handshake (pinned to <paramref name="expectedPeer"/>), reflexive learning, invitation anchoring,
    /// and the overlay bootstrap — independent of <em>how</em> the Vessel was established (TCP, hole-punched UDP,
    /// LAN, relay, …). Transports need only produce a connected Vessel; this is everything above them, and it is
    /// the single seam every reachability path plugs into. On failure the Vessel is disposed.
    /// </summary>
    public async Task<PairedPeer> ConjoinOverVesselAsync(IVessel vessel, Sigil expectedPeer, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vessel);
        await EnsureAddressAllowedAsync(vessel).ConfigureAwait(false);
        try
        {
            using var timed = LinkedHandshakeToken(cancellationToken);
            if (_options.EnableToll)
                await Toll.SolveAsync(vessel, timed.Token).ConfigureAwait(false);
            var conjunction = await NoiseConjunction.InitiateAsync(
                vessel, Identity, Network, Suite, expectedPeer: expectedPeer, cancellationToken: timed.Token).ConfigureAwait(false);
            await DeclareSessionKindAsync(conjunction.Vessel, OverlayControl.KindChannel, timed.Token).ConfigureAwait(false);
            await LearnReflexiveAsync(conjunction.Vessel, conjunction.PeerSigil, initiator: true, cancellationToken).ConfigureAwait(false);
            // We reached this peer through an invitation/known-peer relationship, so anchor it.
            Constellation.MarkAnchored(conjunction.PeerSigil);
            await BootstrapOverlayAsync(conjunction.Vessel, conjunction.PeerSigil, initiator: true, now, cancellationToken).ConfigureAwait(false);
            return new PairedPeer(conjunction.Vessel, conjunction.PeerSigil, conjunction.PeerSealPublicKey, isInitiator: true);
        }
        catch
        {
            await vessel.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// The responder counterpart to <see cref="ConjoinOverVesselAsync"/>: completes an <em>inbound</em> channel
    /// pairing over an already-connected transport Vessel (Toll verification, Noise accept, reflexive learning,
    /// overlay bootstrap). Used when a Vessel was produced out-of-band — e.g. both sides of a hole-punched UDP
    /// path — rather than accepted from the TCP listener. On failure the Vessel is disposed.
    /// </summary>
    public async Task<PairedPeer> AcceptChannelOverVesselAsync(IVessel vessel, DateTimeOffset now, CancellationToken cancellationToken = default)
        => await AcceptSessionOverVesselAsync(vessel, now, courier: false, cancellationToken).ConfigureAwait(false)
           ?? throw new CupriNodeException("Expected a channel session over this vessel.");

    /// <summary>
    /// <see cref="AcceptChannelOverVesselAsync"/>, for an endpoint that may also be asked for a Courier session.
    /// Returns the paired peer for a channel session, or null when the session was a Courier one and has been
    /// handed to the broker.
    /// </summary>
    private async Task<PairedPeer?> AcceptSessionOverVesselAsync(IVessel vessel, DateTimeOffset now, bool courier, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(vessel);
        await EnsureAddressAllowedAsync(vessel).ConfigureAwait(false);
        try
        {
            using var timed = LinkedHandshakeToken(cancellationToken);
            if (_options.EnableToll)
                await Toll.IssueAndVerifyAsync(vessel, _tollSecret, vessel.RemoteEndPoint, DateTimeOffset.UtcNow, timed.Token).ConfigureAwait(false);
            var conjunction = await NoiseConjunction.AcceptAsync(vessel, Identity, Network, Suite, timed.Token).ConfigureAwait(false);
            var kind = await ReadSessionKindAsync(conjunction.Vessel, timed.Token).ConfigureAwait(false);
            if (courier && kind == OverlayControl.KindCourier)
            {
                await ServeCourierAsync(conjunction.Vessel).ConfigureAwait(false);
                return null;
            }
            if (kind != OverlayControl.KindChannel)
                throw new CupriNodeException("Expected a channel session over this vessel.");
            await LearnReflexiveAsync(conjunction.Vessel, conjunction.PeerSigil, initiator: false, cancellationToken).ConfigureAwait(false);
            await BootstrapOverlayAsync(conjunction.Vessel, conjunction.PeerSigil, initiator: false, now, cancellationToken).ConfigureAwait(false);
            return new PairedPeer(conjunction.Vessel, conjunction.PeerSigil, conjunction.PeerSealPublicKey, isInitiator: false);
        }
        catch
        {
            await vessel.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Re-dials a previously trusted peer directly from its cached beacons — no fresh Intonation — pinning
    /// its <see cref="KnownPeer.Sigil"/> so any other identity answering at that address is rejected. Tries
    /// each dialable beacon in turn. This is the fast path back to contacts we have already Consecrated with.
    /// </summary>
    public async Task<PairedPeer> ReconnectAsync(KnownPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        Exception? last = null;

        if (_options.Mode == ReachabilityMode.TorOnly)
        {
            // Onion-only reconnect: dial the peer's .onion, never a clearnet beacon.
            var onion = peer.Beacons.FirstOrDefault(b => b.Kind == EndpointKind.Onion)
                        ?? throw new CupriNodeException("This trusted peer has no onion address; it can't be reached in Tor-only mode.");
            return await ConjoinViaOnionAsync(onion.Host, peer.Sigil, DateTimeOffset.UtcNow, cancellationToken).ConfigureAwait(false);
        }

        var dialable = DialableInPriorityOrder(peer.Beacons);
        if (dialable.Count == 0)
            throw new CupriNodeException("Known peer has no dialable beacon.");

        foreach (var beacon in dialable)
        {
            IVessel vessel;
            try { vessel = await DialTcpAsync(beacon, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { last = ex; continue; }

            // ConjoinOverVesselAsync disposes the vessel on failure, so we just try the next beacon.
            try { return await ConjoinOverVesselAsync(vessel, peer.Sigil, DateTimeOffset.UtcNow, cancellationToken).ConfigureAwait(false); }
            catch (Exception ex) { last = ex; }
        }

        throw new CupriNodeException($"Could not reconnect to the trusted peer: {last?.Message ?? "all beacons unreachable"}.");
    }

    /// <summary>
    /// Accepts inbound connections and returns the next one that wants a channel. Inbound <em>overlay
    /// control</em> connections (DHT discovery) are served internally and transparently — the caller only
    /// ever receives channel peers, so an app's accept loop doubles as the node's overlay-serving loop.
    /// </summary>
    public async Task<PairedPeer> AcceptAsync(CancellationToken cancellationToken = default)
        => await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Starts the single background loop that accepts inbound connections and dispatches them by kind.</summary>
    internal void StartAcceptDispatch() => _ = AcceptDispatchLoopAsync(_lifetime.Token);

    /// <summary>
    /// Accepts inbound connections and hands each to a bounded background handshake worker. Gating on a free
    /// handshake slot BEFORE accepting means a flood — or a batch of slow peers that connect and stall — queues
    /// in the kernel backlog instead of stalling the loop: no single un-authenticated peer can block serving.
    /// </summary>
    private async Task AcceptDispatchLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try { await _handshakeSlots.WaitAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }

            VesselSession vessel;
            try
            {
                vessel = await _listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { _handshakeSlots.Release(); break; }
            catch { _handshakeSlots.Release(); continue; } // transient accept error — keep serving

            _ = Task.Run(async () =>
            {
                try { await HandleInboundAsync(vessel, cancellationToken).ConfigureAwait(false); }
                finally { _handshakeSlots.Release(); } // free the slot after the handshake (not the whole session)
            }, cancellationToken);
        }
    }

    /// <summary>
    /// Completes one inbound connection's handshake and dispatches it: overlay-control / effigy / pageant sessions
    /// are served internally; a channel pairing is handed to a waiting <see cref="AcceptAsync"/> caller via the
    /// accepted queue. Any handshake failure just drops the connection — it never affects the accept loop.
    /// </summary>
    private async Task HandleInboundAsync(VesselSession vessel, CancellationToken cancellationToken)
    {
        // Subnet fence: drop an inbound connection from a disallowed address before doing any handshake work.
        if (vessel.RemoteEndPoint is System.Net.IPEndPoint remote && !IsAddressAllowed(remote.Address))
        {
            await vessel.DisposeAsync().ConfigureAwait(false);
            return;
        }

        NoiseConjunctionResult conjunction;
        byte kind;
        try
        {
            using var timed = LinkedHandshakeToken(cancellationToken);
            // Issue and verify the pre-handshake Toll before allocating any Noise state (anti-exhaustion).
            if (_options.EnableToll)
                await Toll.IssueAndVerifyAsync(vessel, _tollSecret, vessel.RemoteEndPoint, DateTimeOffset.UtcNow, timed.Token).ConfigureAwait(false);
            conjunction = await NoiseConjunction.AcceptAsync(vessel, Identity, Network, Suite, timed.Token).ConfigureAwait(false);
            kind = await ReadSessionKindAsync(conjunction.Vessel, timed.Token).ConfigureAwait(false);
        }
        catch
        {
            // A failed, timed-out, or cancelled handshake must never tear down serving; just drop this connection.
            await vessel.DisposeAsync().ConfigureAwait(false);
            return;
        }

        if (kind == OverlayControl.KindControl)
        {
            var served = conjunction.Vessel;
            var peerSigil = conjunction.PeerSigil;
            if (!TryReserveControlSlot(peerSigil, out var budget))
            {
                await served.DisposeAsync().ConfigureAwait(false);
                return;
            }
            _ = Task.Run(async () =>
            {
                try { await ServeControlAsync(served, budget, cancellationToken).ConfigureAwait(false); }
                finally { ReleaseControlSlot(peerSigil, budget); }
            }, cancellationToken);
            return;
        }

        if (kind == OverlayControl.KindEffigy)
        {
            // A decoy channel session, served internally with cover traffic — never a real channel. Held under
            // the global cap AND the per-peer budget so one Sigil cannot monopolize the global control budget.
            var served = conjunction.Vessel;
            var peerSigil = conjunction.PeerSigil;
            if (!TryReserveControlSlot(peerSigil, out var budget))
            {
                await served.DisposeAsync().ConfigureAwait(false);
                return;
            }
            _ = Task.Run(async () =>
            {
                try { await ServeEffigyAsync(served, cancellationToken).ConfigureAwait(false); }
                finally { ReleaseControlSlot(peerSigil, budget); }
            }, cancellationToken);
            return;
        }

        if (kind == OverlayControl.KindPageant)
        {
            // An inbound Pageant (fake-group) clique edge — same Wards as a control connection.
            var served = conjunction.Vessel;
            var peerSigil = conjunction.PeerSigil;
            if (!TryReserveControlSlot(peerSigil, out var budget))
            {
                await served.DisposeAsync().ConfigureAwait(false);
                return;
            }
            _ = Task.Run(async () =>
            {
                try { await BindPageantEdgeAsync(served, peerSigil, cancellationToken).ConfigureAwait(false); }
                finally { ReleaseControlSlot(peerSigil, budget); }
            }, cancellationToken);
            return;
        }

        if (kind == OverlayControl.KindCourier)
        {
            // A Courier session (reserve/request a browser offer and answer). Served only when we opt in.
            await ServeCourierAsync(conjunction.Vessel).ConfigureAwait(false);
            return;
        }

        if (kind == OverlayControl.KindFerryman)
        {
            // A Ferryman rendezvous (reserve/broker). Served only when we opt in as a relay; otherwise dropped.
            var served = conjunction.Vessel;
            if (_options.EnableFerryman)
                _ = Task.Run(() => ServeFerrymanAsync(served, cancellationToken), cancellationToken);
            else
                await served.DisposeAsync().ConfigureAwait(false);
            return;
        }

        await LearnReflexiveAsync(conjunction.Vessel, conjunction.PeerSigil, initiator: false, cancellationToken).ConfigureAwait(false);
        await BootstrapOverlayAsync(conjunction.Vessel, conjunction.PeerSigil, initiator: false, DateTimeOffset.UtcNow, cancellationToken).ConfigureAwait(false);
        var peer = new PairedPeer(conjunction.Vessel, conjunction.PeerSigil, conjunction.PeerSealPublicKey, isInitiator: false);
        if (!_accepted.Writer.TryWrite(peer))
            await peer.DisposeAsync().ConfigureAwait(false); // no one is accepting channels (or the backlog is full) — drop it
    }

    /// <summary>
    /// Reserves an inbound serving slot for a peer: the global control-connection cap plus the per-peer connection
    /// cap (a Ward so one Sigil cannot monopolize the global budget), applied uniformly to control, effigy, and
    /// pageant sessions. Returns false if either cap is hit; on success the caller must <see cref="ReleaseControlSlot"/>.
    /// </summary>
    private bool TryReserveControlSlot(Sigil peerSigil, out PeerControlBudget budget)
    {
        budget = _peerBudgets.GetOrAdd(peerSigil, _ =>
            new PeerControlBudget(_options.MaxControlRequestsPerWindow, _options.ControlWindowSeconds * 1000L));
        if (Interlocked.Increment(ref _activeControlConnections) > _options.MaxConcurrentControlConnections
            || !budget.TryOpenConnection(_options.MaxControlConnectionsPerPeer))
        {
            Interlocked.Decrement(ref _activeControlConnections);
            return false;
        }
        return true;
    }

    private void ReleaseControlSlot(Sigil peerSigil, PeerControlBudget budget)
    {
        // Drop the peer's budget once it has no more connections (bounds memory).
        if (budget.CloseConnection() == 0)
            _peerBudgets.TryRemove(new KeyValuePair<Sigil, PeerControlBudget>(peerSigil, budget));
        Interlocked.Decrement(ref _activeControlConnections);
    }

    /// <summary>
    /// Consecrates a channel with a peer using a Watchword, yielding an encrypted channel session.
    /// <para>
    /// Layer separation: pass <see cref="ConsecrateOptions.ChannelIdentity"/> — a channel persona distinct
    /// from this node's overlay identity — to speak and hold membership under the persona, so what the node
    /// SAYS in the channel is unlinkable to the overlay Sigil it cultivates the network under. The overlay
    /// identity is used only for L1 (pairing, routing, anchoring). When no persona is given the overlay
    /// identity is used (no L1/L2 separation).
    /// </para>
    /// <para>
    /// When a gated (Sanction/Sealed) <see cref="ConsecrateOptions.Admission"/> is supplied, each side
    /// additionally proves membership of the <em>persona</em> — either the persona is the owner, or it holds
    /// an owner-signed Investiture for that persona — with a session-bound signature proving possession of
    /// the persona key. Membership is thus anchored to the persona, never to the overlay Sigil.
    /// </para>
    /// </summary>
    public async Task<ArcanumSession> ConsecrateAsync(PairedPeer peer, Watchword watchword, DateTimeOffset now,
        ConsecrateOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(watchword);

        // The persona under which we speak and hold membership in this channel (overlay identity if none).
        var persona = options?.ChannelIdentity ?? new RiteIdentity(Identity.Seal.PublicKey, Identity.Seal.PrivateKey);

        var keys = ArcanumKeys.Derive(watchword, Suite);
        using var timed = LinkedTimeout(cancellationToken, _options.ConsecrationTimeout);
        var consecration = peer.IsInitiator
            ? await ConsecrationHandshake.InitiateAsync(peer.Vessel, keys, Identity.Sigil, peer.PeerSigil, now, Suite, cancellationToken: timed.Token).ConfigureAwait(false)
            : await ConsecrationHandshake.AcceptAsync(peer.Vessel, keys, Identity.Sigil, peer.PeerSigil, now, Suite, cancellationToken: timed.Token).ConfigureAwait(false);

        // Enforce owner-gated admission over the (already encrypted) vessel before the session is usable.
        if (options?.Admission is { } admission)
            await EnforceAdmissionAsync(peer, admission, persona, consecration.SessionKey, Ownership.ChannelId(keys), now, timed.Token).ConfigureAwait(false);

        // L1 anchoring uses the OVERLAY Sigil (cultivating the network) — deliberately not the persona.
        Constellation.MarkAnchored(peer.PeerSigil);
        return new ArcanumSession(peer.Vessel, consecration.Epoch, consecration.SessionKey, Suite,
            peer.IsInitiator ? VeilRole.Initiator : VeilRole.Responder, persona, _options.RequireSignedAuthors);
    }

    private async Task EnforceAdmissionAsync(PairedPeer peer, ArcanumAdmission admission, RiteIdentity persona, byte[] sessionKey, byte[] channelId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var descriptor = admission.Descriptor;
        if (!Ownership.VerifyDescriptor(descriptor, Suite) || !descriptor.ChannelId.AsSpan().SequenceEqual(channelId))
            throw new CupriNodeException("Channel descriptor is invalid or belongs to a different channel.");

        // Aperture/Anarch are open: the Watchword alone is membership, so no credential exchange.
        if (descriptor.AccessMode is not (ArcanumEntry.Sanction or ArcanumEntry.Sealed))
            return;

        // Bind the possession proof to this session so a captured claim cannot be replayed elsewhere — and to the
        // signer's role in it, so it cannot be replayed back either. Each side signs the commitment for its own
        // role and checks the peer's against the other: a claim echoed to the side that made it does not verify.
        var myCommitment = AdmissionCommitment(channelId, sessionKey, asInitiator: peer.IsInitiator);
        var peerCommitment = AdmissionCommitment(channelId, sessionKey, asInitiator: !peer.IsInitiator);
        var myClaim = BuildAdmissionClaim(persona, descriptor, admission.MyInvestiture, myCommitment);
        byte[] peerClaim;
        if (peer.IsInitiator)
        {
            await peer.Vessel.SendAsync(ConsecrationHandshake.ChannelStream, myClaim, cancellationToken).ConfigureAwait(false);
            peerClaim = await ReceiveAdmissionClaimAsync(peer.Vessel, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            peerClaim = await ReceiveAdmissionClaimAsync(peer.Vessel, cancellationToken).ConfigureAwait(false);
            await peer.Vessel.SendAsync(ConsecrationHandshake.ChannelStream, myClaim, cancellationToken).ConfigureAwait(false);
        }

        VerifyAdmissionClaim(peerClaim, descriptor, channelId, peerCommitment, now);
    }

    private byte[] AdmissionCommitment(byte[] channelId, byte[] sessionKey, bool asInitiator)
    {
        var w = new Codex.CodexWriter();
        w.WriteString("cuprinet/admission/v2");
        w.WriteString(asInitiator ? "initiator" : "responder");
        w.WriteBytes(channelId);
        w.WriteBytes(sessionKey);
        return Suite.Hash.Sha384(w.ToArray());
    }

    private byte[] BuildAdmissionClaim(RiteIdentity persona, ChannelDescriptor descriptor, Investiture? myInvestiture, byte[] commitment)
    {
        var w = new Codex.CodexWriter();
        w.WriteBytes(persona.SealPublicKey);
        if (persona.SealPublicKey.AsSpan().SequenceEqual(descriptor.OwnerPublicKey))
        {
            w.WriteByte(0); // this persona is the owner
        }
        else
        {
            if (myInvestiture is null)
                throw new CupriNodeException("This channel is owner-gated but no membership Investiture was provided.");
            w.WriteByte(1);
            w.WriteBytes(Ownership.EncodeInvestiture(myInvestiture));
        }

        // Prove possession of the persona key, bound to this session — the membership proof, decoupled
        // from the overlay identity the transport authenticated.
        w.WriteBytes(Suite.CreateSigner(persona.SealPrivateKey).Sign(commitment));
        return w.ToArray();
    }

    private void VerifyAdmissionClaim(byte[] claim, ChannelDescriptor descriptor, byte[] channelId, byte[] commitment, DateTimeOffset now)
    {
        var r = new Codex.CodexReader(claim);
        var personaPublicKey = r.ReadBytes().ToArray();
        if (personaPublicKey.Length is 0 or > SealLimits.MaxPublicKeyBytes)
            throw new CupriNodeException("Malformed admission claim.");
        var tag = r.ReadByte();
        Investiture? investiture = tag switch
        {
            0 => null,
            1 => Ownership.DecodeInvestiture(r.ReadBytes()),
            _ => throw new CupriNodeException("Malformed admission claim."),
        };
        var signature = r.ReadBytes().ToArray();

        // Possession + freshness: the peer signed this session's commitment with the persona key it claims.
        if (!Suite.Verifier.Verify(commitment, signature, personaPublicKey))
            throw new CupriNodeException("Admission possession proof failed.");

        if (tag == 0)
        {
            if (!personaPublicKey.AsSpan().SequenceEqual(descriptor.OwnerPublicKey))
                throw new CupriNodeException("Peer claimed channel ownership but its persona is not the owner.");
            return;
        }

        // The Investiture must name the very persona that just proved possession, and be owner-signed.
        if (!investiture!.MemberSealPublicKey.AsSpan().SequenceEqual(personaPublicKey))
            throw new CupriNodeException("Peer's Investiture names a different persona.");
        if (!Ownership.VerifyInvestiture(investiture, descriptor.OwnerPublicKey, channelId, Suite, now))
            throw new CupriNodeException("Peer's Investiture did not verify against the channel owner.");
    }

    private static async Task<byte[]> ReceiveAdmissionClaimAsync(IVessel vessel, CancellationToken cancellationToken)
    {
        var frame = await vessel.ReceiveAsync(cancellationToken).ConfigureAwait(false)
                    ?? throw new CupriNodeException("Vessel closed during admission.");
        if (frame.StreamId != ConsecrationHandshake.ChannelStream)
            throw new CupriNodeException($"Unexpected frame on stream {frame.StreamId} during admission.");
        return frame.Payload;
    }

    private static CancellationTokenSource LinkedHandshakeToken(CancellationToken cancellationToken)
        => LinkedTimeout(cancellationToken, HandshakeTimeout);

    /// <summary>A linked token source that also cancels after <paramref name="timeout"/> — the uniform deadline seam.</summary>
    private static CancellationTokenSource LinkedTimeout(CancellationToken cancellationToken, TimeSpan timeout)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        return cts;
    }

    private async Task LearnReflexiveAsync(IVessel vessel, Sigil peerSigil, bool initiator, CancellationToken cancellationToken)
    {
        if (!_options.EnableReflexiveDiscovery || _options.Mode == ReachabilityMode.TorOnly)
            return; // Tor-only: no clearnet reflexive address to learn or advertise
        try
        {
            using var timed = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timed.CancelAfter(TimeSpan.FromSeconds(5));
            // Always run the exchange so the peer can learn ITS reflexive address from us. But only trust the
            // report about US when WE initiated — i.e. from a peer we chose to dial. An inbound connector's
            // report is free to forge, so it is deliberately not counted (anti-Sybil, Layer 2).
            var observed = await ReflexiveExchange.ExchangeAsync(vessel, initiator, cancellationToken: timed.Token).ConfigureAwait(false);
            if (initiator && vessel.RemoteEndPoint is System.Net.IPEndPoint reporter)
                ReflexiveObserver.Observe(peerSigil, reporter.Address, observed, ReflexiveWeight(peerSigil));
        }
        catch
        {
            // best-effort: pairing succeeds even when reflexive discovery is unavailable
        }
    }

    /// <summary>
    /// How much a reporter's reflexive vote counts (Layer 4 anti-Sybil): a peer we dialled but don't yet track
    /// counts minimally; one that has earned <see cref="ConstellationEntry.Standing"/> counts more; a quarantined
    /// (Excommunicate) or heavily <see cref="ConstellationEntry.Taint"/>ed one counts for nothing. So a burst of
    /// fresh Sybil identities carries far less weight than peers the node has a good history with.
    /// </summary>
    private int ReflexiveWeight(Sigil reporter)
    {
        var entry = Constellation.Get(reporter);
        if (entry is null)
            return 1; // dialled but untracked — minimal, non-zero trust
        if (entry.Bucket == PeerBucket.Excommunicate)
            return 0; // quarantined for misbehaviour — no vote
        // Weight comes from an anchored relationship (a real Intonation/Consecration), not raw Standing — which a
        // peer can farm cheaply by answering gossip. Reflexive reporters are pairing peers, so this is normally 2.
        return Constellation.IsAnchored(reporter) ? 2 : 1;
    }

    public async ValueTask DisposeAsync()
    {
        await _lifetime.CancelAsync().ConfigureAwait(false);
        // Stop handing out new pairings and dispose any that were accepted but never taken.
        _accepted.Writer.TryComplete();
        while (_accepted.Reader.TryRead(out var pending))
            await pending.DisposeAsync().ConfigureAwait(false);
        DisposeLan();
        await DisposeTorAsync().ConfigureAwait(false);
        await DisposeWebRtcAsync().ConfigureAwait(false);
        await DisposeOverlayAsync().ConfigureAwait(false);
        await DisposeShrineListenerAsync().ConfigureAwait(false);
        await _listener.DisposeAsync().ConfigureAwait(false);
        _handshakeSlots.Dispose();
        _lifetime.Dispose();
    }
}
