# Browser to browser communication

Status: implemented on `feature/browser-peer-rendezvous`. Reviewed: 2026-12-03. Owner: Codex.
Review deployment settings and browser results before public rollout.

Two browser peers use a public node to exchange a finite WebRTC offer and answer, then communicate directly.
The node carries L1 coordination metadata. It never accepts a stream of L2 content, including encrypted content.
This extends the Ferryman model without changing native UDP brokering.

## Privacy and protocol boundaries

Share signed, expiring invitations out of band. There is no global identity directory or room listing.
Each broker connection uses a throwaway identity; the direct-session identity and channel secret stay in the
private invitation. Reservation ownership is proved with a separate fresh key and the Noise handshake hash.

Before opening a coordinator transport, the client asks the application to approve metadata exposure and then
pins the coordinator's Sigil. The sample remembers approved fingerprints and discovery providers locally;
a changed key requires approval again. The coordinator sees source addresses, handles, timing, ICE credentials,
DTLS fingerprints and finite candidate lists. STUN providers also see source addresses. This is not anonymity.

Courier accepts only bounded, typed data-channel connection parameters. It rejects TURN candidates, media and
arbitrary SDP. The browser checks that the selected ICE pair is direct UDP. A failed direct path remains a
failed connection; CupriNet has no content-relay fallback. Tor-only nodes suppress Courier and STUN listeners
and advertisements. Browser Tor support is outside this version.

## Implementation

- `CupriNet.Courier`: socket-free broker/client, signed purpose-bound advertisements, private peer invitations
  and authenticated direct sessions. Reuses Toll, Noise, Codex, CupriMark, Consecration and signed Veil Conduits.
- `CupriNet.Courier.Browser`: browser-native WebRTC adapter and repository-owned JavaScript module. Reliable,
  ordered data only, finite gathered descriptions, bounded queues and send backpressure. No default discovery provider.
- `CupriNodeOptions.CourierWebRtcTransport`: separate optional broker socket with the node's subnet fence.
  `IntoneCourierLink` signs its purpose, static endpoint and explicit STUN list; ordinary links stay unchanged.
- `StunDiscoveryServer`: optional native UDP Binding service, bounded and rate-limited, with no forwarding or
  CHANGE_REQUEST support. Separate from the authenticated ICE-lite endpoint.
- Lodestar: opt-in Courier/STUN configuration, `courier.link` and a clearnet-only `/courier.json` advertisement.
- [Browser sample](../samples/BrowserPeers.Host/README.md): Blazor WebAssembly client with a local ASP.NET Core
  host, private invitations, fingerprint consent and direct messages. VS Code launch configuration is included.

A broker connection reserves a handle or submits one offer. The requester pays Tribute before target lookup.
The broker assigns a random attempt ID; the target answers or refuses. Deadlines and connection, source,
reservation and pending-attempt caps bound work. Disconnected requesters release their attempts; late answers
leave the reservation intact. Keepalives occur every 20 seconds until the reservation closes.

The direct peer session authenticates the invited host's identity, binds the actual offer/answer DTLS fingerprints
inside Noise, negotiates the smaller message ceiling, then runs Consecration. This prevents a coordinator from
substituting identities or splicing separate WebRTC connections while forwarding authentication traffic.
The Conduit payload limit reserves 1024 bytes for framing and authentication and never exceeds 192 KiB.
After connection, the sample closes both coordinator connections. See [the wire format](../spec/12-courier.md).

## Validation

Verified on Windows with two independent Chromium 147.0.7727.15 contexts through the existing MCPHub browser service:

- Invitation creation, inspection, explicit consent, browser-to-managed-node coordination and browser-to-browser ICE.
- STUN gathering produced host and server-reflexive candidates using the new standalone discovery service.
- Noise, DTLS binding and Consecration completed; signed, encrypted messages arrived in both directions.
- After stopping the coordinator and HTTP host, both browsers continued exchanging messages directly.
- Disconnect/reset returned both peers to Ready. TURN configuration was rejected, and an unreachable
  loopback UDP candidate failed without a relay fallback.

Automated tests cover protocol bounds, reservation ownership, consent before transport creation, broker pinning,
expiry, wrong networks, signed endpoint/discovery tampering, substituted peer identities and DTLS pipes,
negotiated 64 KiB message ceilings, cancellation, admission limits, Tor suppression and real UDP STUN Binding.
Existing native Ferryman, Shrine and Tor tests remain in the full test gate.
The final full suite passed all 600 tests; the browser sample published and the browser package included its static assets.

The browser sample uses the managed WebAssembly runtime with `WasmBuildNative=false`. AOT is deferred because
the user excluded Python and Node tooling. Browser JavaScript runs in the browser; no package-manager build step
or CDN dependency was introduced. CPU, throughput and startup performance have not been benchmarked.

The optional Tor dependency could not restore from GitHub Packages in this environment. Validation used locally
packed public release tags CupriTor `v0.1.5` and CupriCurve `v0.1.0`, preserving pinned versions. The existing ignored
`nuget.local.config` name holds the local feed override; no credentials or feed changes belong in source.

## Networking cost

Courier adds setup connections, authentication, proof-of-work and a finite offer/answer exchange. An invitation
waiting for a peer also sends keepalives. An established session has no coordinator forwarding hop.
WebRTC still adds ICE/DTLS/SCTP overhead, and CupriNet adds framing, signatures and encryption.

With padding disabled, the signed Conduit test measured:

| Application payload | DataChannel message |
| --- | --- |
| 64 bytes | 230 bytes |
| 256 bytes | 423 bytes |
| 1024 bytes | 1191 bytes |

These counts include Conduit framing and its author envelope, 36-byte Veil expansion, the 16-byte Noise tag
and vessel stream identifiers. They exclude SCTP, DTLS, UDP/IP, acknowledgements, retransmissions and setup traffic.
Reliable ordered delivery means packet loss can delay newer game updates behind an older message. An unordered
transport needs an explicit counter, replay-protection and authentication design; it cannot replace this vessel.

## Follow-up

No public service has been updated. Chromium testing so far used one Windows machine, not a WAN NAT matrix.

| Action | Owner | Acceptance condition |
| --- | --- | --- |
| Review and deploy the public coordinator | User | Approve branch and opt-in ports/discovery settings; verify fresh signed advertisement over HTTPS |
| Test separate networks and browsers | Codex; network participants TBD | Record browser versions, LAN/WAN reachability, blocked UDP failure and cleanup |
| Integrate Funtown and its Rust/WASM client | Codex | Consumer protocol/vector tests, invitation UX and gameplay replication tested against this coordinator |
| Benchmark and consider AOT | TBD | Measure setup, CPU and throughput; approve required toolchain before changing the build |

The CupriNet browser path is implemented. Funtown replication and a Rust consumer are separate integration work.
