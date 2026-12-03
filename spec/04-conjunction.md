# 4. Conjunction: first contact

> **Status: Draft.** Describes the reference implementation at commit `8a35e12`. This is the first layer intended to
> reach Candidate.

Every connection — node to node, Pilgrim to Shrine, and requester to Ferryman — starts with the same handshake on
stream 0:

```
 Initiator (I)                                Responder (R)
      │                                             │
      │◀──────────── Toll challenge ─────────────── │   §4.1  cleartext, if the Toll is enabled
      │ ───────────── Toll echo ──────────────────▶ │
      │ ───────────── msg 1 ──────────────────────▶ │   §4.2  cleartext transport handshake:
      │◀──────────── msg 2 ──────────────────────── │         two messages (v3) or three (v2)
      │ ─ ─ ─ ─ ─ ─ ─ msg 3  (v2 only) ─ ─ ─ ─ ─ ─▶ │
      │                 ── Split ──                 │         all later frames encrypted (03 §3.5)
      │ ───────────── identity binding ───────────▶ │   §4.3
      │◀──────────── identity binding | refusal ─── │
      │ ───────────── session kind (stream 6) ────▶ │   pairing only; see 07
```

Until the bindings have been exchanged, a frame on any stream other than 0 is a handshake failure.

On any handshake failure, a side closes the Vessel without sending anything. The refusal in §4.3.3 is the one
exception.

The whole handshake SHOULD be bounded by a single deadline. The reference value is 30 s.

## 4.1 Toll (pre-handshake cookie)

The Toll makes an initiator show it can receive at its source address before the responder does any public-key work.
The responder keeps no per-connection state: it recomputes the cookie from the echo.

### 4.1.1 Messages

**Challenge** (R → I, sent as soon as the transport connects):

| Field | Type | Notes |
|---|---|---|
| minVersion | `varuint` | lowest Toll version R accepts (≤ 65,535) |
| maxVersion | `varuint` | highest Toll version R accepts (≤ 65,535) |
| issuedAt | `u64` | Unix seconds |
| cookie | `bytes<len>` | 16 bytes |

**Echo** (I → R):

| Field | Type | Notes |
|---|---|---|
| agreedVersion | `varuint` | the version I selected from the range ([05](05-versioning.md)) |
| issuedAt | `u64` | copied from the challenge |
| cookie | `bytes<len>` | copied from the challenge |

### 4.1.2 Cookie

```
cookie = HMAC-SHA256(key = toll_secret, msg = addr ‖ u64(issuedAt))[0..16)
```

- `toll_secret` is 32 random bytes per responder, held only in memory.
- `addr` is the initiator's IP address: 4 bytes (IPv4) or 16 bytes (IPv6). The port is excluded. When the transport
  has no IP endpoint (DataChannel, Tor), `addr` is empty.

### 4.1.3 Verification

R MUST close the connection unless all of the following hold:

1. `agreedVersion` ≤ 65,535 and is accepted by R;
2. `0 ≤ now − issuedAt ≤ 30 s`, where `now` is read when the echo arrives;
3. the cookie matches the recomputed value, compared in constant time.

*Reference:* `src/CupriNet.Conjunction/Toll.cs:21-113`.

> **Resolved (OI-04.1):** the reference responder used to judge the echo against the time of issue, so the wait was
> never counted and a cookie stamped later than the present was accepted. It now reads the clock when the echo
> arrives. Validation stays stateless, so a cookie minted for the same address on another connection is still accepted
> within the 30 s window; that is by design.
>
> **Open (OI-04.2):** whether the Toll is used is configuration, not signalled in-band. A mismatched pair fails by
> parse error or timeout. Proposal: make the Toll mandatory, or give the first byte a discriminator.
>
> **Open (OI-04.3):** the Toll exchange is not bound into the Noise prologue, so its version negotiation is
> unauthenticated. The cookie is variable-length on the wire although only 16 bytes is valid. On non-IP transports
> the cookie binds nothing.

## 4.2 Transport handshake

There are two, one per Conjunction version. Neither authenticates anything durable: each gives the two ends a
forward-secret encrypted channel and a handshake hash `h`. **Identity comes only from §4.3.**

| Conjunction | Handshake | Protected by |
|---|---|---|
| **v3** | one ephemeral ML-KEM-1024 exchange (§4.2.2) | ML-KEM-1024, AES-256-GCM, SHA-512 |
| **v2** | `Noise_XX_25519_ChaChaPoly_SHA256` (§4.2.3) | X25519, ChaCha20-Poly1305, SHA-256 |

v3 is a Security bump over v2 ([05 §5.4](05-versioning.md)), so the floor is 3. A node normally carries a
*bridge*: a CupriMark floor override that keeps v2 acceptable. Such a node speaks both, and is called *dual*
here. A node with no bridge, or whose bridge has run out, *requires v3*: it speaks v3 only.
A node from before v3 speaks v2 only.

### 4.2.1 Choosing the handshake

The first message tells the responder what the initiator speaks. Each message is the whole payload of one stream-0
frame.

| Initiator | Message 1 | Bytes |
|---|---|---|
| requires v3 | the v3 message 1: an encapsulation key `ek` | 1568 |
| dual | the v2 message 1 with `ek` as its Noise payload: `e ‖ ek` | 32 + 1568 = 1600 |
| v2 only | the v2 message 1, no payload: `e` | 32 |

The responder acts on the length of message 1:

| Length | Responder speaks v3 | Responder is v2 only |
|---|---|---|
| 1568 | runs v3 on the message | reads 32 bytes as `e` and the rest as payload; answers v2. The initiator closes |
| 1600 | runs v3 on the last 1568 bytes. The first 32 are ignored and are not hashed | reads `e`, hashes the rest as payload, answers v2 |
| 32 | runs v2; closes if it requires v3 | runs v2 |
| other | closes | — |

A responder that speaks v3 MUST run v3 whenever it is offered. The initiator tells the answers apart by length: the
v2 message 2 is exactly 96 bytes, and the v3 message 2 is 1584.

| Answer | Initiator |
|---|---|
| 96 bytes | continues v2 with message 3. An initiator that requires v3 closes instead |
| otherwise | reads it as the v3 message 2 |

Outcomes:

| | Responder: requires v3 | Responder: dual | Responder: v2 only |
|---|---|---|---|
| **Initiator: requires v3** | v3 | v3 | refused |
| **Initiator: dual** | v3 | v3 | v2 |
| **Initiator: v2 only** | refused | v2 | v2 |

**Downgrade.** Two nodes that both speak v3 MUST NOT end up on v2. Two things enforce it:

1. Noise hashes the payload of message 1. If something on the path removes `ek`, the initiator has hashed it and
   the responder has not, and the v2 handshake fails at message 2.
2. Each side signs its version range into its binding (§4.3.2). A receiver MUST close the connection when the
   version selected from the two ranges ([05 §5.2](05-versioning.md)) is not the version whose handshake ran
   (§4.3.4 step 8).

*Reference:* `src/CupriNet.Conjunction/NoiseConjunction.cs` (`InitiateTransportAsync`, `AcceptTransportAsync`).

### 4.2.2 Version 3: ML-KEM-1024

One ephemeral ML-KEM-1024 exchange, driving the symmetric state of the Noise Protocol Framework (revision 34, §5).

| Parameter | Value |
|---|---|
| Protocol name | `CupriNet_KEMNN_MLKEM1024_AESGCM_SHA512` (38 bytes) |
| Pattern | `-> e` · `<- ekem` |
| KEM | ML-KEM-1024 (02 §2.1) |
| Cipher | AES-256-GCM. Nonce = 32 zero bits ‖ the 64-bit counter, **big-endian** (Noise §12.3) |
| Hash | SHA-512, so `HASHLEN` = 64. HKDF is HKDF-SHA512. A cipher key is the first 32 bytes of its 64-byte HKDF output (Noise §5.2) |
| Prologue | empty |
| Handshake payloads | empty, in both messages |

The name is not a registered Noise protocol name: Noise defines no KEM patterns. The tokens are processed as
follows, with `MixHash`, `MixKey`, `EncryptAndHash` and `Split` exactly as Noise defines them.

Initialisation follows Noise §5.2: the name is 38 bytes, which is at most `HASHLEN`, so `h` is the name padded with
zero bytes to 64 bytes, and `ck = h`. Then `MixHash(prologue)` with the empty prologue.

| Message | Direction | Processing | Bytes |
|---|---|---|---|
| 1 | I → R | I generates an ML-KEM-1024 key pair `(dk, ek)`. Sends `ek`. `MixHash(ek)`. Then `EncryptAndHash(empty)`, which adds nothing, as no key is set | 1568 |
| 2 | R → I | R computes `(ct, ss) = Encapsulate(ek)`. Sends `ct`. `MixHash(ct)`, `MixKey(ss)`. Then `EncryptAndHash(empty)`, a 16-byte tag | 1568 + 16 = 1584 |

When a dual initiator sent `e ‖ ek` (§4.2.1), message 1 here is `ek` alone, for both sides.

On reading message 2, I computes `ss = Decapsulate(dk, ct)`, performs the same `MixHash(ct)` and `MixKey(ss)`, and
verifies the tag. I MUST discard `dk` once it has done so.

After message 2, both sides call Split:

- I sends with `k1` and receives with `k2`; R does the reverse;
- `handshake_hash` (`h`, 64 bytes) is kept for §4.3.

A receiver MUST close the connection when:

- message 2 is shorter than 1584 bytes;
- `ek` fails the ML-KEM input check (02 §2.2);
- the tag of message 2 does not verify;
- either message carries a payload, that is, any bytes beyond those in the table.

A known-answer vector is in [`test-vectors/04-conjunction.json`](test-vectors/04-conjunction.json). The symmetric
state is also tested against the cacophony vector for `Noise_XX_25519_AESGCM_SHA512`, which exercises the same
hash, key truncation, nonce layout and split (`tests/CupriNet.UnitTests/NoiseKemTests.cs`).

*Reference:* `src/CupriNet.Noise/NoiseKemHandshakeState.cs`, `src/CupriNet.Noise/NoiseStates.cs`.

**Why this is enough.** Anyone can complete this handshake with anyone, including a party sitting between two
others. Such a party holds two sessions with two different handshake hashes. Each end signs its own hash (§4.3), so
a binding carried from one session to the other fails to verify.

### 4.2.3 Version 2: Noise_XX

| Parameter | Value |
|---|---|
| Protocol name | `Noise_XX_25519_ChaChaPoly_SHA256` (exactly 32 bytes, so `h₀` = the name, unhashed) |
| Pattern | `-> e` · `<- e, ee, s, es` · `-> s, se` |
| Prologue | empty |
| Static key `s` | a **fresh X25519 key pair per connection**. It is *not* an identity |
| Handshake payloads | message 1: empty, or the 1568-byte `ek` of a dual initiator (§4.2.1). Messages 2 and 3: empty |

| Message | Direction | Bytes |
|---|---|---|
| 1 | I → R | `e` (32), then the payload in the clear (0 or 1568) |
| 2 | R → I | `e` (32) ‖ enc(`s`) (48) ‖ enc(empty) (16) = 96 |
| 3 | I → R | enc(`s`) (48) ‖ enc(empty) (16) = 64 |

After message 3, both sides call Split as in §4.2.2. `handshake_hash` is 32 bytes.

Noise processing follows the Noise Protocol Framework revision 34 exactly. A known-answer test against the
cacophony/snow vectors is in `tests/CupriNet.UnitTests/NoiseKnownAnswerTests.cs`.

*Reference:* `src/CupriNet.Noise/NoiseHandshakeState.cs`.

Recorded v2 traffic can be decrypted by whoever later breaks X25519. A node that must not produce any requires v3.

> **Resolved (OI-04.4):** received handshake payloads used to be decrypted and discarded, and message 1 accepted
> trailing bytes, which were mixed into `h`. The one payload now defined is the offer in message 1. A receiver that
> speaks v3 rejects any other. (A node from before v3 still discards them.)

## 4.3 Identity binding

Each side proves possession of its long-term Ed25519 identity key (its **Seal**) by signing the handshake hash. Both
messages are transport messages on stream 0, encrypted under the keys from §4.2.

### 4.3.1 Order

1. I sends its binding.
2. R reads I's binding. R picks which identity to present: a node presents its own; a Shrine host selects by target
   tag (10 §10.2.3).
3. R sends its binding, or a refusal (§4.3.3).
4. Each side verifies the other's binding (§4.3.4).

No message follows the two bindings.

### 4.3.2 Binding

| Field | Type | Notes |
|---|---|---|
| bindingVersion | `u8` | the Conjunction whose handshake ran: `0x03` or `0x02`. A receiver MUST reject any other value, including the one for the handshake that did not run. `0x01` is the retired Conjunction v1 format |
| network | `string` | the overlay name (Concordium). Peers MUST agree on it exactly |
| sealPublicKey | `bytes<len>` | Ed25519 public key, 32 bytes |
| minOrdinal | `varuint` | lowest Conjunction version supported, ≤ 65,535 |
| maxOrdinal | `varuint` | highest Conjunction version supported, ≤ 65,535 |
| signature | `bytes<len>` | 64 bytes, see below |
| targetTag | `bytes<len>` | empty, or 32 bytes on a Pilgrimage (10 §10.2.3). A receiver MUST treat a missing field as empty |

```
signed_message = label ‖ handshake_hash ‖ u16(minOrdinal) ‖ u16(maxOrdinal)

v3:  label = "cuprinet/conjunction/binding/v3",  handshake_hash is 64 bytes
v2:  label = "cuprinet/conjunction/binding/v2",  handshake_hash is 32 bytes
signature      = Ed25519.Sign(seal_private_key, signed_message)
```

The label is 31 bytes of raw ASCII with no length prefix, so the signed message is 99 bytes (v3) or 67 bytes (v2).
It keeps a binding signature from ever being valid as anything else the Seal signs, or under the other handshake.

`minOrdinal` and `maxOrdinal` are the node's supported range, `[2, 3]`, whether or not it has a bridge. A node
that requires v3 still advertises 2, and refuses it at negotiation as below its floor (05 §5.2).

The signature does not cover `network` or `targetTag`. The Noise channel protects both, and `h` is unique to the
session.

### 4.3.3 Refusal

| Field | Type |
|---|---|
| marker | `u8` = `0xFF` |
| reason | `string` (UTF-8, human-readable) |

R MAY send a refusal instead of its binding when it has no identity to present for I's request. It then closes. The
only refusal currently defined is `"no such Shrine at this endpoint"`.

### 4.3.4 Verification

A receiver MUST perform these checks in order, and MUST close the Vessel on the first failure:

1. the first byte is the number of the Conjunction whose handshake ran (or `0xFF`, which means a refusal: report it
   and close);
2. the binding parses, and each ordinal is ≤ 65,535;
3. `network` equals the receiver's own network name (byte-exact);
4. `minOrdinal ≤ maxOrdinal`;
5. `signature` verifies over `signed_message` under `sealPublicKey`;
6. if the receiver expects a particular peer, `SHA-256(sealPublicKey)` equals that peer's Sigil. This is how pinning
   works for a known peer, a Shrine Signet or a relay;
7. CupriMark negotiation of the `conjunction` component over `[minOrdinal, maxOrdinal]` succeeds ([05](05-versioning.md));
8. the version it selects is the version whose handshake ran (§4.2.1).

The peer's identity is `SHA-256(sealPublicKey)`.

*Reference:* `src/CupriNet.Conjunction/NoiseConjunction.cs:31-264`.

> **Resolved (OI-04.5):** the signed message begins with a domain-separation label (since binding format 2,
> Conjunction v2).
>
> **Open (OI-04.6):** I reveals its long-term identity before authenticating R, and a resolving R sends its own
> identity before verifying I's. For an ordinary pairing, a party in the middle therefore learns both identities.
> Pilgrims and Ferryman requesters use throwaway identities, which limits the exposure.
>
> **Open (OI-04.7):** negotiation failure is not signalled: one side may consider the session open while the other
> has closed it. The negotiated Conjunction version is computed but nothing dispatches on it yet.
>
> **Open (OI-04.8):** `network` has no defined canonical form (case, normalisation, maximum length). The refusal
> `reason` has no maximum length.

## 4.4 Initiator identities by connection kind

| Connection | Initiator identity | Responder pinned? |
|---|---|---|
| Node pairing | the node's Seal | if dialing a known peer |
| Pilgrimage | throwaway, fresh per visit | yes, to the Signet |
| Ferryman request | throwaway | see [11](11-traversal.md) |
| Effigy (cover traffic) | see [09](09-rites.md) | — |

## 4.5 Legacy handshake (not part of the protocol)

`src/CupriNet.Conjunction/ConjunctionHandshake.cs` defines an older unencrypted Hello/Binding exchange. Only tests use
it. It is **not** part of this specification, and a conforming implementation MUST NOT accept it.
