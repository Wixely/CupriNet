# Browser to browser communication

Status: the coordinator, client API and direct-session authentication are implemented. The browser client is
not in this repository. Review deployment settings before public rollout.

Two browser peers use a public node to exchange a finite WebRTC offer and answer, then communicate directly.
The node carries L1 coordination metadata. It never accepts a stream of L2 content, including encrypted content.
This extends the Ferryman model without changing native UDP brokering.

## Privacy and protocol boundaries

Share signed, expiring invitations out of band. There is no global identity directory or room listing.
Each broker connection uses a throwaway identity; the direct-session identity and channel secret stay in the
private invitation. Reservation ownership is proved with a separate fresh key and the Noise handshake hash.

Before opening a coordinator transport, the client asks the application to approve metadata exposure and then
pins the coordinator's Sigil. An application should remember approved fingerprints and discovery providers,
and ask again when a key changes. The coordinator sees source addresses, handles, timing, ICE credentials,
DTLS fingerprints and finite candidate lists. STUN providers also see source addresses. This is not anonymity.

Courier accepts only bounded, typed data-channel connection parameters. It rejects TURN candidates, media and
arbitrary SDP. The browser checks that the selected ICE pair is direct UDP. A failed direct path remains a
failed connection; CupriNet has no content-relay fallback. Tor-only nodes suppress Courier and STUN listeners
and advertisements. Browser Tor support is outside this version.

## Implementation

- `CupriNet.Courier`: socket-free broker/client, signed purpose-bound advertisements, private peer invitations
  and authenticated direct sessions. Reuses Toll, Noise, Codex, CupriMark, Consecration and signed Veil Conduits.
- The browser side is a transport: an `IDataChannel` over the browser's `RTCPeerConnection`, wrapped in a
  `DataChannelVessel`. It belongs with the browser client, outside this repository. It must carry reliable,
  ordered data only, gather a finite description before sending, bound its queues and add no default discovery
  provider.
- `CupriNodeOptions.EnableCourier`: the node accepts Courier sessions on its ordinary endpoints, as a session
  kind, the way it accepts Ferryman ones. There is no separate socket. On an endpoint that also hosts Shrines, a
  Courier client names the node as its target, with the same blinded tag a Pilgrim names a Shrine by.
  `IntoneCourierLink` signs its purpose, static endpoint and explicit STUN list; ordinary links stay unchanged.
- `StunDiscoveryServer`: optional native UDP Binding service, bounded and rate-limited, with no forwarding or
  CHANGE_REQUEST support. Separate from the authenticated ICE-lite endpoint.
- Lodestar: opt-in Courier/STUN configuration, `courier.link` and a clearnet-only `/courier.json` advertisement.

A broker connection reserves a handle or submits one offer. Both pay Tribute: the target to hold a reservation,
the requester before any target lookup.
The broker assigns a random attempt ID; the target answers or refuses. Deadlines and connection, source,
reservation and pending-attempt caps bound work. Disconnected requesters release their attempts; late answers
leave the reservation intact. Keepalives occur every 20 seconds until the reservation closes.

The direct peer session authenticates the invited host's identity, binds the actual offer/answer DTLS fingerprints
inside Noise, negotiates the smaller message ceiling, then runs Consecration. This prevents a coordinator from
substituting identities or splicing separate WebRTC connections while forwarding authentication traffic.
The Conduit payload limit reserves 1024 bytes for framing and authentication and never exceeds 192 KiB.
After connection, a client closes both coordinator connections. See [the wire format](../spec/12-courier.md).

## Validation

Automated tests cover protocol bounds, reservation ownership, consent before transport creation, broker pinning,
expiry, wrong networks, signed endpoint/discovery tampering, substituted peer identities and DTLS pipes,
negotiated 64 KiB message ceilings, cancellation, admission limits, Tor suppression and real UDP STUN Binding.
Existing native Ferryman, Shrine and Tor tests remain in the full test gate.

A prototype browser client, since removed from this repository, was run in two Chromium 147 contexts on one
Windows machine: coordination, STUN gathering, authentication and direct messages in both directions, including
after the coordinator stopped. Nothing has been tested across a WAN or in other browsers. CPU, throughput and
startup performance have not been benchmarked.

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

No public service has been updated.

- Build the browser client outside this repository.
- Test separate networks and browsers: record versions, LAN/WAN reachability, blocked UDP and cleanup.
- Review the opt-in ports and discovery settings before deploying a public coordinator.
