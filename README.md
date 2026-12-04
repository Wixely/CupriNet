# CupriNet

**A 100% managed, decentralized, pseudonymous peer-to-peer networking library for .NET 10 and .NET 11.**

CupriNet is a from-scratch overlay network + secure channel stack written in pure C# — no native
dependencies, no OS TLS, no QUIC. Nodes find each other and route metadata under pseudonymous identities,
then open **direct, authenticated, end-to-end encrypted** channels to actually communicate. Transport
security is [Noise](https://noiseprotocol.org/) over TCP; cryptography is managed
([BouncyCastle](https://www.bouncycastle.org/) primitives behind a swappable seam).

> Status: pre-1.0, evolving. The cryptographic core (ML-KEM handshake with identity binding, channel Consecration,
> signed documents) is real and reviewed; **689 unit tests** pass. Not yet audited for production use.
> See the [roadmap](ROADMAP.md) for what's done, next, and deliberately out of scope.

## The model — two layers

```
Application  Message (Epistle) · Data (Conduit) · File (Reliquary)  + reliable retry (Vigil)
──────────────────────────────────────────────────────────────────────────────────────────
Channel (L2, Arcanum)   authenticated · DIRECT-ONLY  — channel content is never relayed
  Watchword (Name#Salt) → Argon2id → HKDF subkeys · Noise channel handshake · ownership/membership
──────────────────────────────────────────────────────────────────────────────────────────
Overlay (L1, Concordance)   pseudonymous · ROUTABLE  — only L1 metadata is relayed
  bucketed peer table · sampled gossip · iterative discovery · channel advertisements (PoW-priced)
──────────────────────────────────────────────────────────────────────────────────────────
Transport (Vessel)   TCP + length-prefixed framing + stream multiplexing · ML-KEM handshake · UDP for NAT
```

> **Which transport, and what will it carry?** Vessels come in two families — byte-stream (TCP, reliable UDP, Tor;
> 16 MiB frames) and message (WebRTC DataChannel; a hard 256 KiB) — and that difference is the source of every size
> limit in the stack, including the 192 KiB the site rites enforce. Full reference, with how to carry more than one
> frame's worth: [design/transports-and-limits.md](design/transports-and-limits.md).

- **Layer 1 (Concordance)** — a shared overlay many unrelated groups use. Nodes participate under a
  pseudonymous identity (a *Sigil*), exchange minimal metadata, route discovery/referrals, and **never
  forward application traffic**.
- **Layer 2 (Arcanum)** — the channels where clients actually talk. Members authenticate via a shared
  channel code (`Name#Salt`) plus optional owner-issued credentials, and connect **directly** to each
  other (hole-punched if needed). L2 content is never relayed through a third node.

## What's in the box

- **Browser-to-browser peers**: the optional Courier endpoint exchanges bounded connection metadata.
  Browsers then authenticate and send channel messages directly, with no content relay or TURN fallback.
  See the [design](design/browser-peers.md) and [wire format](spec/12-courier.md). The browser client itself
  is not in this repository.

- **Mesh-magnet links (Intonations)** — `cuprinet://intone/…`: a signed, expiring bootstrap document
  carrying a node's reachability candidates + a sample of seed peers (and, for a node that accepts browsers,
  its static WebRTC endpoint parameters). It is several kilobytes, so share it as text; for a QR code there is
  a short link, a *Summons*, that carries a fingerprint, addresses and the WebRTC parameters, and names either
  the node or one site it hosts.
- **NAT traversal** — LAN discovery, NAT-PMP auto port-mapping, mutual-link UDP hole punching, and a
  pure-managed reliable-UDP transport, all behind the transport-agnostic pairing seam.
- **Tor** — optional onion transport ([CupriTor](https://github.com/Wixely/CupriTor), managed, no native
  daemon): **dual-stack** (clearnet + `.onion` at once) or a strict **onion-only** mode that hides the IP.
- **Browser clients (WebRTC)** — a node can accept **browser** WebRTC DataChannel peers with **no signalling
  server**: it publishes its static endpoint parameters in the signed link and the browser dials them directly.
  The managed ICE / **DTLS 1.3** / SCTP stack is [CupriWebRTC](https://github.com/Wixely/CupriWebRTC) (browsers
  now require DTLS 1.3), consumed through the optional `CupriNet.WebRtc` binding — the browser is just another
  peer, with Noise + Consecration running over the DataChannel unchanged.
- **Shrines — sites hosted over L2** — a node can serve content at a **self-authenticating `cupri1…` address** (a
  generated key, like a `.onion`, kept separate from the node's overlay identity so hosting leaks nothing about it).
  A visitor pins that address during the handshake — only the key-holder can answer, and nothing identifying crosses
  the wire — then fetches over an HTTP-shaped request/response rite, with static-file or app-callback handlers,
  subscribes to **named live feeds** pushed over the same connection (no polling, no WebSocket), and — for a protocol
  that is neither shape — drives a **raw duplex session** over that same visit. Bulk content past the message ceiling
  travels as a chunked, hash-verified **relic**, so a client proves a blob's integrity before executing it.
  `node.ListenForPilgrims()` opens a port of its own where the Signet is presented unconditionally — dial it and pin
  the address, no accept loop to write — and **one endpoint can serve many sites**: a visitor names the one it wants
  *blinded* inside the encrypted handshake, so no selector is ever sent in the clear and an endpoint that does not
  host it learns only that. Direct-only, no overlay join, and browser DataChannels route straight in. See
  [design/shrines.md](design/shrines.md).
- **Traffic-analysis cover** — overlay gossip fuzzing, long-lived decoy connections (hot fuzz), decoy
  channel sessions (effigies), and fake groups (pageants).
- **Warm start** — an encrypted local cache of known peers so a node reconnects directly after restart.
- **Version negotiation ([CupriMark](https://github.com/Wixely/CupriMark))** — handshakes range-negotiate a
  shared protocol version (bound into the transcript against downgrades); signed documents accept by security
  floor / buried lifecycle. Newer and older nodes interoperate through a deliberate window instead of a flag day.

## Repository layout

| Path | What |
|---|---|
| `src/CupriNet.Abstractions` | IDs, options, records (Sigil, Seal, Beacon, Intonation…) |
| `src/CupriNet.Alembic*` | crypto seam + BouncyCastle suite (+ a gated insecure dev suite) |
| `src/CupriNet.Codex` | canonical serialization, framing, versioning |
| `src/CupriNet.Vessel` · `CupriNet.Noise` | TCP/UDP transport, mux; the transport handshake |
| `src/CupriNet.Concordance` | peer table, gossip, discovery routing |
| `src/CupriNet.Arcanum` | channel codes, key derivation, adverts, ownership |
| `src/CupriNet.Rites` | message / data / file / site (Oracle, Auspice, Relic, Conduit) protocols + retry |
| `src/CupriNet.Traversal` | LAN discovery, NAT-PMP, hole punch, reliable-UDP |
| `src/CupriNet.Persistence` | `ISecretStore` + encrypted file store |
| `src/CupriNet.Shrine` | **`Pilgrimage`** — visit an L2 site without running a node (socket-free, so browser/WASM-safe) |
| `design/` | the design notes: [shrines](design/shrines.md), [transports & limits](design/transports-and-limits.md), [ferryman](design/ferryman.md), [webrtc clients](design/webrtc-clients.md), [post-quantum](design/post-quantum.md) |
| `src/CupriNet.Hosting` | **`CupriNode`** — the public API |
| `src/CupriNet.Marks` | CupriMark version negotiation — the [catalogue](src/CupriNet.Marks/README.md) & floors |
| `src/CupriNet.Tor` | CupriTor onion transport binding (needs the CupriTor feed) |
| `src/CupriNet.WebRtc` | CupriWebRTC transport binding — browsers over WebRTC / DTLS 1.3 (needs the CupriWebRTC feed) |
| `node/CupriNet.Lodestar` | headless "keep the network alive" overlay node — see its [README](node/CupriNet.Lodestar/README.md) |
| `samples/CupriChatLite` | Barebones chat + file-transfer sample (Avalonia) — see its [README](samples/CupriChatLite/README.md) |
| `tests/CupriNet.UnitTests` | the test suite |

## Quick start

```csharp
await using var node = await CupriNode.CreateAsync(new CupriNodeOptions
{
    Concordium = "example.chat",           // which network
    ListenAddress = IPAddress.Any,
});

// Mint a link to share (paste; node.SummonUri() is the short one for a QR code), or connect to one you received.
string link = node.IntoneUri(TimeSpan.FromHours(2), DateTimeOffset.UtcNow);
var peer = await node.ConjoinAsync(intonation, DateTimeOffset.UtcNow);   // pair + Noise handshake

// Open an authenticated channel over the paired peer.
var watchword = Watchword.Parse("Dungeons&Dragons#<salt>");
var channel = await node.ConsecrateAsync(peer, watchword, DateTimeOffset.UtcNow);
```

Or host a site instead — no channel, no overlay join, and a visitor needs no node of its own:

```csharp
// Host: the Signet's cupri1… address IS the site URL. Host several and one port serves them all.
node.HostShrine(signet, new StaticFileOracleHandler("wwwroot-l2"));
var endpoint = node.ListenForPilgrims();          // 0 → an OS-assigned port
Console.WriteLine($"{node.ShrineAddress} at {endpoint}");

// Visit: dial it, pin the address, fetch.
var vessel = await TcpVessel.ConnectAsync(host, port, cancellationToken: ct);
await using var shrine = await Pilgrimage.OverVesselAsync(vessel, signetSigil, network, suite, enableToll: true, ct);
var page = await shrine.ConsultAsync(OracleRequest.Get("/index.html"), ct);
```

## Building

Requires the **.NET 11 SDK** (it builds for both .NET 10 and .NET 11; the executables run on .NET 10) and access to the **[Wixely GitHub Packages](https://github.com/Wixely)** feed
(a GitHub token with `read:packages`; see [`nuget.config`](nuget.config)). The core depends on
[CupriMark](https://github.com/Wixely/CupriMark) (version negotiation); the Tor bits on
[CupriTor](https://github.com/Wixely/CupriTor) and the WebRTC bits on
[CupriWebRTC](https://github.com/Wixely/CupriWebRTC) — all published there.

```bash
# Full test suite
dotnet test tests/CupriNet.UnitTests/CupriNet.UnitTests.csproj -c Release

# The headless Lodestar node (self-contained single file)
dotnet publish node/CupriNet.Lodestar/CupriNet.Lodestar.csproj -c Release -r linux-x64 \
  --self-contained true -p:PublishSingleFile=true -o out/lodestar
```

Tor is exposed purely through the `IOnionTransport` seam, so the library's *design* keeps it optional even
though the package is pulled in for the samples and Lodestar.

## Continuous integration

`.github/workflows/build.yml` runs on every push. Because the core now depends on CupriMark (and the Tor
bits on CupriTor) from the Wixely feed, the build jobs authenticate it with a `PACKAGES_TOKEN` secret (an org
`read:packages` PAT) or the workflow token:

- **test** — builds and runs the full suite (the authoritative gate).
- **pack** — packs the core NuGet packages.
- **publish-lodestar / docker-lodestar** — `win-x64` + `linux-x64` Lodestar binaries and a container image
  (the Docker build takes the feed token as a BuildKit secret).
- **publish-app (CupriChatLite)** — the Tor-enabled sample (best-effort).

On a `v*` tag, artifacts are attached to a GitHub Release and the Lodestar image is pushed to GHCR.

## License

MIT. Copyright © Wixely. Cryptographic primitives via BouncyCastle (MIT-compatible).
