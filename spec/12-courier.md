# 12 Courier browser rendezvous

Status: draft. Implemented, with signed invitations. Reviewed 2026-12-03.

## Session boundary

Courier is L1 metadata brokering. It is a **session kind** ([07 §7.1](07-overlay.md)), like the Ferryman: a
client connects to a node's ordinary endpoint (TCP, or the WebRTC entry point for a browser), performs the Toll
and the Conjunction, and then declares kind **6** in one frame on stream 6. A node that does not coordinate
closes the connection.

The client creates a throwaway identity for this connection and pins the broker's Sigil. It also names the broker
as its **target**: the binding's target tag (10 §10.2.3) is computed over the broker's own Sigil. An endpoint that
also hosts Shrines presents a Shrine to a caller with any other target, so this is what makes it answer as the
node. An endpoint that hosts none ignores the tag. The broker does not join the client to the overlay or receive
its direct-session identity. The transport is supplied as an `IVessel`; a browser client supplies a
`DataChannelVessel`.

A node's coordination can be advertised through `CupriNode.IntoneCourierLink`, which signs the Courier purpose,
the WebRTC entry point and explicit STUN providers. Ordinary node and Shrine links do not say that a node
coordinates.

After the kind marker, all protocol frames use logical stream 6 inside Noise. Each is `[verb:u8][courier-version:u8][fields]`.
CupriMark component `courier`, ordinal 1, governs acceptance. Codex lengths, integers and strings apply throughout.
Decoders reject unknown versions, verbs, statuses, trailing data and frames larger than 8448 bytes.

## Frames

| Verb | Value | Direction | Fields |
| --- | --- | --- | --- |
| Hello | 1 | Broker to client | Tribute difficulty u8, at most 24 |
| Reserve | 2 | Target to broker | handle bytes[32], rendezvous public key bytes (2624), signature bytes (4691), Tribute nonce bytes, at most 64 |
| Reserved | 3 | Broker to target | status u8 |
| Request | 4 | Requester to broker | handle bytes[32], encoded description bytes, Tribute nonce bytes, at most 64 |
| Notify | 5 | Broker to target | random attempt bytes[16], encoded offer description bytes |
| Answer | 6 | Target to broker | attempt bytes[16], status u8, encoded answer description bytes only on success |
| Result | 7 | Broker to requester | status u8, encoded answer description bytes only on success |
| KeepAlive | 8 | Target to broker | none |

A decoder bounds the Reserve key at 2624 bytes and the signature at 4691; verification requires exactly those
(02 §2.2).

Statuses are success 0, refused 1, busy 2 and unavailable 3. The current broker uses unavailable for either a
missing handle or a full pending-attempt budget. A requester pays the advertised Tribute before any target lookup
or notification. It sends one offer per connection; extra frames or a disconnect end that attempt.

After one Reserve or Request, the connection cannot change roles. Reserved connections accept only KeepAlive
and Answer. Unknown, expired and duplicate attempt answers have no effect. Disconnection removes a reservation
and completes its pending requests as unavailable. Request deadlines remove pending attempts.

## Description

An encoded description is at most 8192 bytes and contains:

1. ICE ufrag string, 4 through 256 ASCII ICE characters.
2. ICE password string, 22 through 256 ASCII ICE characters.
3. SHA-256 DTLS fingerprint bytes[32]. It stays SHA-256: it is the browser's (02 §2.1).
4. Maximum message bytes u32, nonzero.
5. Candidate count varuint, 1 through 16.
6. Each candidate: host string, port varuint in 1 through 65535, priority u32, kind u8.

ICE characters are ASCII letters, digits, `+` and `/`. Candidate kinds are host 1, srflx 2 and prflx 3.
All candidates describe UDP component 1 for a single data-channel media section; those constants are not encoded.
Hosts are IP literals or syntactically valid `.local` mDNS names, at most 253 characters. Unspecified, broadcast
and multicast addresses are rejected. Private and loopback addresses remain valid for local connectivity.
There is no TURN candidate, media payload, arbitrary SDP field or generic forwarding verb.

A browser client maps one data-only media section, gathers candidates before sending, preserves the DTLS
fingerprint and verifies a direct UDP selected pair. Offers use actpass; browser answers use active; the static
broker uses ICE-lite and passive DTLS. The client uses the actual SCTP message ceiling. No trickle ICE is used.

## Handle and proof subjects

Let `S(domain,a,b,c)` be Codex `string(domain) || bytes(a) || bytes(b) || bytes(c)`, including empty b and c.
The rendezvous key is a composite Seal (02 §2.1.1), fresh for the target's reservation connection. Signatures are
made with it.

- Handle: the first 32 bytes of `SHA-384(S("cuprinet/courier/handle/v1", rendezvousPublicKey, empty, empty))`.
- Reservation signature: Seal over `S("cuprinet/courier/reserve/v1", noiseHandshakeHash, handle, empty)`.
- Reservation Tribute subject: `S("cuprinet/courier/reserve-tribute/v1", noiseHandshakeHash, handle, empty)`.
- Request Tribute subject: `S("cuprinet/courier/request/v1", noiseHandshakeHash, handle, SHA-384(encodedOfferDescription))`,
  the full 48 bytes.

The broker verifies ownership and session binding before accepting a reservation. One connection may own a
handle at a time. Proofs copied from another Noise connection fail. Both Tributes use the existing Tribute solver
and verifier, at the difficulty in Hello. A reservation's is bound to the target's connection and handle; a
request's to the requester's connection, the handle and the offer. A reservation that has not paid is answered
`refused`: holding a slot costs work, as asking for one does.

## Wards and metadata

Defaults: 128 connections, eight per source IPv4 address or IPv6 /64, 64 reservations, four pending attempts
per reservation, difficulty 16, 30-second handshake/request budget and 90-second reservation idle timeout.
An unknown source address shares one conservative bucket. Clients keep reservations alive every 20 seconds.
These limits are configurable through `CourierBrokerOptions`. On a node they apply once the session kind is
known, after the node's own admission of the connection; a broker given a raw transport applies them before any
Toll or handshake work.

The host remains responsible for transport-level allocation limits, subnet policy and endpoint lifetime.
`CupriNode` applies its subnet fence before any handshake and refuses Courier sessions in Tor-only mode. On an
endpoint that hosts Shrines, a Courier caller is subject to the Pilgrim limits (10 §10.2.1) as well. A custom host must apply equivalent policy explicitly. A deployment must not log raw descriptions,
fingerprints, reservation handles or connection transcripts by default.

The broker sees both callers' addresses, timing and negotiation parameters. Direct-session Sigils, Watchwords
and L2 messages are absent from this protocol. Peers must independently authenticate their direct session against
the expected identity in their invitation. A successful Result is not an authenticated peer session.

## Signed advertisements and private invitations

Both link types use `cuprinet://<purpose>/<base64url>`, without padding. Decoded bytes are Codex
`bytes(body) || bytes(signature)`, where the signature is 4691 bytes; a decoder accepts up to that. Reject trailing
bytes and URIs longer than 32768 characters.
Every body begins with `version:u8`. Component `courier-links` currently accepts ordinal 1.

Signatures are made with the composite Seal over `label || 0x00 || body`, the rule for every signed document (02 §2.4). The label is
`cuprinet/courier/broker-link/v<version>` for a broker link and `cuprinet/courier/invitation/v<version>` for an
invitation, so neither signature is valid as the other.

Broker purpose is `courier`. Its body is:

`version:u8 || bytes(IntonationCodec document) || varuint(stunCount) || string(stunServer)*`.

The ordinary signed Intonation must validate against the expected Concordium, have a static WebRTC endpoint
and at least one valid clearnet beacon, and contain no Shrine, Litany or relay routes. The outer signature uses
the same broker key. Up to four explicit `stun:host[:port]` providers are signed into the body; bracketed IPv6
is allowed. TURN, transport query parameters and ports outside 1..65535 are rejected. No implicit public
STUN provider is added. A broker link is valid for at most 24 hours, with 120 seconds of future issue-time skew.

Invitation purpose is `meet`. Its body is:

`version:u8 || bytes(peerSealPublicKey[2624]) || bytes(brokerLink) || bytes(handle[32]) ||
string(Watchword) || issued:u64 || expires:u64`.

`brokerLink` is the broker link's decoded bytes: the same bytes its URL carries after base64url decoding. It is not
a URL string. The invited peer signs this body. Unix times are nonnegative signed-64-bit-compatible seconds; validity is
at most 24 hours and cannot outlast the broker link. A client MUST validate the broker link against the
Concordium the application expects, not the one the invitation names, as well as the invitation signature and
expiry, before connecting. The invitation is a private
capability containing the channel secret; it is never sent to the broker or stored in server URL queries.

## Direct peer authentication

After the reliable ordered DataChannel opens, both peers use the existing Toll and Conjunction ([04](04-conjunction.md)).
The requester initiates and pins the invited host's Sigil. Each reads the actual local and remote DTLS
fingerprints from its WebRTC connection. The fingerprints are SHA-256, 32 bytes each. Define:

`binding = SHA-384(string("cuprinet/courier/dtls-binding/v1") || bytes(offerFingerprint[32]) || bytes(answerFingerprint[32]))[0..32)`.

Inside Noise stream 6, each sends `courier-peer-version:u8 || bytes(binding[32]) || maxMessageBytes:u32`.
Component `courier-peer` currently accepts ordinal 1. Reject a different binding, unknown version, trailing
data, wrong stream or ceiling at most 8192. This binds the authenticated peer to the DTLS pipe and prevents
a coordinator from forwarding Noise across two substituted WebRTC connections.

Run the existing Consecration handshake on the invitation's Watchword after this exchange. The resulting
signed, Veil-encrypted Conduit payload limit is `min(192 KiB, min(localCeiling, remoteCeiling) - 8192)`
(`CourierPeerSession.FramingReserve`).
A browser client also caps the actual DataChannel at 256 KiB. No overlay node or coordinator connection
is needed for subsequent messages. The complete direct authentication has a 30-second budget.
