using CupriMark;

namespace CupriNet.Marks;

/// <summary>
/// CupriNet's CupriMark catalogue: the immutable, hashed registry of every negotiable protocol
/// component and the versions each release speaks. On the wire peers exchange only an ordinal range per
/// component; each side resolves the agreed ordinal against this same built-in catalogue. Adding a
/// capability is an append here (a new <see cref="ComponentVersion"/>) plus the code path that handles
/// it — nodes then range-negotiate the highest common version instead of hard-failing on an equality
/// check, so a newer build keeps talking to an older one through a deliberate, security-aware window.
/// </summary>
public static class CupriMarks
{
    /// <summary>The Conjunction (L1 transport pairing handshake) protocol component.</summary>
    public const string Conjunction = "conjunction";

    /// <summary>The Consecration (L2 Arcanum channel handshake) protocol component.</summary>
    public const string Consecration = "consecration";

    /// <summary>The Decree (signed channel advertisement) document component.</summary>
    public const string Decree = "decree";

    /// <summary>The Intonation (signed connection link) document component.</summary>
    public const string Intonation = "intonation";

    /// <summary>The ChannelDescriptor (owner-signed channel root) document component.</summary>
    public const string ChannelDescriptor = "channel-descriptor";

    /// <summary>The Investiture (owner-signed membership credential) document component.</summary>
    public const string Investiture = "investiture";

    /// <summary>The Toll (pre-handshake stateless anti-DoS cookie exchange) protocol component.</summary>
    public const string Toll = "toll";

    /// <summary>The LanPresence (signed LAN discovery announcement) document component.</summary>
    public const string LanPresence = "lan-presence";

    /// <summary>The KnownPeer (persisted trusted-contact record) document component.</summary>
    public const string KnownPeer = "known-peer";

    /// <summary>The WebRtcEndpoint (static WebRTC params published in an Intonation) block component.</summary>
    public const string WebRtcEndpoint = "webrtc-endpoint";

    /// <summary>The ShrineAddress (a hosted L2 site's Signet, published in an Intonation) block component.</summary>
    public const string ShrineAddress = "shrine-address";

    /// <summary>The Oracle (a Shrine's request/response site rite) frame component.</summary>
    public const string Oracle = "oracle";

    /// <summary>The Auspice (a Shrine's live-feed site rite) frame component.</summary>
    public const string Auspice = "auspice";

    /// <summary>The Relic (a Shrine's chunked bulk-content site rite) frame component.</summary>
    public const string Relic = "relic";

    /// <summary>The Conduit (a Shrine's raw duplex site rite) frame component.</summary>
    public const string Conduit = "conduit";

    /// <summary>The Ferryman (brokered hole-punch signalling between a relay and two NAT'd peers) message component.</summary>
    public const string Ferryman = "ferryman";

    /// <summary>How a Watchword is hardened into its channel's root key. The ordinal is written in the Watchword.</summary>
    public const string Watchword = "watchword";

    /// <summary>Bounded browser-to-browser WebRTC coordination, carried only on L1.</summary>
    public const string Courier = "courier";
    public const string CourierLinks = "courier-links";
    public const string CourierPeer = "courier-peer";

    /// <summary>The Summons: a short, unsigned link naming a node and its addresses.</summary>
    public const string Summons = "summons";

    /// <summary>The RelayRoute (how to reach a node through a Ferryman, published in an Intonation) block component.</summary>
    public const string RelayRoute = "relay-route";

    /// <summary>
    /// The single built-in catalogue for the CupriNet protocol suite. Frozen at first access; its
    /// SHA-256 <see cref="Catalogue.Id"/> identifies exactly this set of definitions, so two builds that
    /// share an ordinal resolve it to identical behaviour without trusting each other.
    /// </summary>
    public static Catalogue Catalogue { get; } = Build();

    private static Catalogue Build() => CupriMark.Catalogue.Create("cuprinet",
    [
        new Component(Conjunction,
        [
            // v1 — the Noise_XX transport handshake with an Ed25519 identity binding over the Noise
            // handshake hash. Buried: its transport left each frame's stream id outside the AEAD, where it could
            // be rewritten on-path and read by anyone, and its binding signature carried no domain label.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the stream id is sealed with the payload (authenticated and hidden), and the identity binding
            // signs a labelled context. Buried: its session keys came from X25519 alone.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — the transport handshake is one ephemeral ML-KEM-1024 exchange over AES-256-GCM and SHA-512, in
            // place of Noise_XX over X25519. Buried: its binding was signed by an Ed25519 key alone.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Buried),
            // v4 — the handshake exchanges keys with ML-KEM-1024 and X25519 together, the identity binding is made
            // with the composite Seal (Ed25519 and ML-DSA-87), and a Sigil is the SHA-384 of that key. A security bump, and a new identity for every node: nothing earlier is negotiable.
            new ComponentVersion(4, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(Consecration,
        [
            // v1 — the Watchword key-confirmation channel handshake, transcript-bound to the channel
            // Ascendant, epoch, both peer Sigils, and both nonces. Buried: in its admission exchange both sides
            // signed the same commitment, so a peer with no credential could echo the other's claim back.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the admission commitment names the signer's role, so a claim only ever verifies as the side
            // that made it. Buried with the move to v3.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — the key schedule runs on HKDF-SHA-384 and the Veil it keys seals with AES-256-GCM, in place of
            // HKDF-SHA-256 and ChaCha20-Poly1305. A security bump: v2 is not negotiable at all.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(Decree,
        [
            // v1 — the signed, epoch-scoped channel advertisement document. Buried: its signature named no document type.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the same advert, signed under the label cuprinet/decree/v2.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — signed with the composite Seal (Ed25519 and ML-DSA-87). A document signed by Ed25519 alone is refused.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(Intonation,
        [
            // v1 — the signed connection link (inviter identity, beacons, litany, severance). Buried: its signature named no document type.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the same link, signed under the label cuprinet/intonation/v2.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — signed with the composite Seal (Ed25519 and ML-DSA-87). A document signed by Ed25519 alone is refused.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(ChannelDescriptor,
        [
            // v1 — the founding owner-signed channel root (Reign 0). Buried: its signature named no document type.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the same root, signed under the label cuprinet/channel-descriptor/v2.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — signed with the composite Seal (Ed25519 and ML-DSA-87). A document signed by Ed25519 alone is refused.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(Investiture,
        [
            // v1 — the owner-signed membership credential. Buried: its signature named no document type.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the same credential, signed under the label cuprinet/investiture/v2.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — signed with the composite Seal (Ed25519 and ML-DSA-87). A document signed by Ed25519 alone is refused.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(Toll,
        [
            // v1 — the address-bound HMAC cookie challenge/echo issued before any Noise state is allocated.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(LanPresence,
        [
            // v1 — the signed LAN broadcast advertising identity, network, and listen port. Buried: its signature named no document type.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Buried),
            // v2 — the same announcement, signed under the label cuprinet/lan-presence/v2.
            new ComponentVersion(2, BumpReason.Security, VersionStatus.Buried),
            // v3 — a Sigil and a port, unsigned. A Seal's key and signature no longer fit a broadcast datagram, and
            // the Conjunction that follows a discovery pins the Sigil whatever the announcement said.
            new ComponentVersion(3, BumpReason.Security, VersionStatus.Active),
        ]),
        new Component(KnownPeer,
        [
            // v1 — the persisted trusted-contact record (Sigil, Seal key, cached beacons, last-seen).
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(WebRtcEndpoint,
        [
            // v1 — the static WebRTC block on an Intonation (ICE ufrag/pwd, DTLS fingerprint, host UDP port).
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(ShrineAddress,
        [
            // v1 — the Signet (its Sigil) of an L2 Shrine this node hosts, published in its Intonation.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Oracle,
        [
            // v1 — the HTTP-shaped request/response frame a Pilgrim exchanges with a Shrine.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Auspice,
        [
            // v1 — the live-feed frame (attend/depart/snapshot/update/sealed) a Shrine emanates.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Relic,
        [
            // v1 — the chunked bulk-content frames (manifest and chunk, request and delivery) that carry a
            // Reliquary transfer over a Pilgrimage.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Ferryman,
        [
            // v1 — reserve / rendezvous / offer / notify. The first versioned form: a target reserves under the
            // hash of a per-relay rendezvous key and signs over the connection's handshake hash, and a requester
            // pays a Tribute over its own. (What came before carried no version, reserved under a hash of the
            // Sigil, signed with the Seal, and priced nothing.)
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Summons,
        [
            // v1 — a network name, a Sigil and up to four beacons. Not signed: the Conjunction pins the Sigil.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
            // v2 — a kind byte says whether the Sigil is a node's or a Shrine's, and tagged fields follow the
            // beacons: a WebRTC endpoint, the application's name for what is hosted, and the application's own.
            // v1 stays accepted: it reads as a node with none of them.
            new ComponentVersion(2, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(RelayRoute,
        [
            // v1 — the relay routes on an Intonation: each a relay's Sigil and address plus the handle to ask for.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Watchword,
        [
            // v1 — Argon2id (64 MiB, t = 3, p = 1). A Watchword with no mark.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
            // v2 — PBKDF2-HMAC-SHA-512, 600,000 iterations. Neither is a security bump over the other: which to use
            // is the channel creator's choice, and both stay acceptable until one is retired.
            new ComponentVersion(2, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(Courier,
        [
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
        new Component(CourierLinks, [new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active)]),
        new Component(CourierPeer, [new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active)]),
        new Component(Conduit,
        [
            // v1 — the raw duplex frames a Pilgrim and a Shrine exchange under an application's own ProtocolId.
            // Versioned only on the Pilgrimage path: the Arcanum conduit predates the catalogue and keeps
            // inheriting its compatibility from the Consecration handshake, so its bytes are untouched.
            new ComponentVersion(1, BumpReason.Functionality, VersionStatus.Active),
        ]),
    ]);

    /// <summary>The ordinal range this build advertises for <paramref name="component"/> (what a peer negotiates against).</summary>
    public static OrdinalRange Supported(string component) => Require(component).Supported;

    /// <summary>
    /// Negotiates the highest mutually-supported ordinal for <paramref name="component"/> against a peer's
    /// advertised range, clamped to this build's security floor. Inspect <see cref="NegotiationResult.Accepted"/>.
    /// </summary>
    public static NegotiationResult Negotiate(string component, OrdinalRange peerAdvertised) =>
        Negotiator.Negotiate(Require(component), peerAdvertised);

    /// <summary>
    /// Whether this build accepts a one-way document/message stamped at <paramref name="version"/> for
    /// <paramref name="component"/> — i.e. it is a version we support, at or above our security floor, and
    /// not buried. Equivalent to negotiating against a peer that speaks only that single version, so it
    /// reuses the exact floor/lifecycle rules: a too-new version (above our max) or a superseded/buried one
    /// is refused. Use this for versioned documents (a Decree, a link) that carry no negotiation exchange.
    /// </summary>
    public static bool Accepts(string component, int version) =>
        version is >= 0 and <= ushort.MaxValue
        && Negotiator.Negotiate(Require(component), OrdinalRange.Create((ushort)version, (ushort)version)).Accepted;

    private static Component Require(string component) =>
        Catalogue.Component(component)
        ?? throw new ArgumentException($"Unknown CupriNet catalogue component '{component}'.", nameof(component));
}
