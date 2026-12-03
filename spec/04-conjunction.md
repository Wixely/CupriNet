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
      │ ───────────── msg 1 (1600 B) ─────────────▶ │   §4.2  cleartext transport handshake:
      │◀──────────── msg 2 (1632 B) ─────────────── │         two messages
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
cookie = HMAC-SHA384(key = toll_secret, msg = addr ‖ u64(issuedAt))[0..16)
```

- `toll_secret` is 32 random bytes per responder, held only in memory.
- `addr` is the initiator's IP address: 4 bytes (IPv4) or 16 bytes (IPv6). The port is excluded. When the transport
  has no IP endpoint (DataChannel, Tor), `addr` is empty.

### 4.1.3 Verification

R MUST close the connection unless all of the following hold:

1. `agreedVersion` ≤ 65,535 and is accepted by R;
2. `0 ≤ now − issuedAt ≤ 30 s`, where `now` is read when the echo arrives;
3. the cookie matches the recomputed value, compared in constant time.

*Reference:* `src/CupriNet.Conjunction/Toll.cs`.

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

There is one handshake, that of Conjunction v4. It does not authenticate anything durable: it gives the two ends a
forward-secret encrypted channel and a handshake hash `h`. **Identity comes only from §4.3.**

It exchanges keys twice over: an ephemeral X25519 exchange and an ephemeral ML-KEM-1024 exchange, in the shape of
the Noise hybrid-forward-secrecy extension (`hfs`) applied to the `NN` pattern. Both secrets are mixed into the
keys, so the session is read only by breaking both. Each message is the whole payload of one stream-0 frame.

| Parameter | Value |
|---|---|
| Protocol name | `Noise_NNhfs_25519+MLKEM1024_AESGCM_SHA512` (41 bytes) |
| Pattern | `-> e, e1` · `<- e, ee, ekem1` |
| DH | X25519 (02 §2.1) |
| KEM | ML-KEM-1024 (02 §2.1) |
| Cipher | AES-256-GCM. Nonce = 32 zero bits ‖ the 64-bit counter, **big-endian** (Noise §12.3) |
| Hash | SHA-512, so `HASHLEN` = 64. HKDF is HKDF-SHA512. A cipher key is the first 32 bytes of its 64-byte HKDF output (Noise §5.2) |
| Prologue | empty |
| Handshake payloads | empty, in both messages |

`MLKEM1024` is not a registered Noise KEM name. The tokens are processed as follows, with `MixHash`, `MixKey`,
`EncryptAndHash`, `DecryptAndHash` and `Split` exactly as Noise defines them (revision 34, §5).

Initialisation follows Noise §5.2: the name is 41 bytes, which is at most `HASHLEN`, so `h` is the name padded with
zero bytes to 64 bytes, and `ck = h`. Then `MixHash(prologue)` with the empty prologue.

| Message | Direction | Token | Processing | Bytes |
|---|---|---|---|---|
| 1 | I → R | `e` | I generates an X25519 key pair. Sends the public key. `MixHash` of it | 32 |
| | | `e1` | I generates an ML-KEM-1024 key pair `(dk, ek)`. Sends `EncryptAndHash(ek)`, which is `ek` itself, as no key is set | 1568 |
| | | payload | `EncryptAndHash(empty)`, which adds nothing | 0 |
| 2 | R → I | `e` | R generates an X25519 key pair. Sends the public key. `MixHash` of it | 32 |
| | | `ee` | `MixKey(X25519(own private key, peer public key))` | 0 |
| | | `ekem1` | R computes `(ct, ss) = Encapsulate(ek)`. Sends `EncryptAndHash(ct)`. Then `MixKey(ss)` | 1568 + 16 |
| | | payload | `EncryptAndHash(empty)`, a 16-byte tag | 16 |

Message 1 is 1600 bytes and message 2 is 1632.

On reading message 2, I performs the same `MixHash` and the same `MixKey` for `ee`, opens `ct` with
`DecryptAndHash`, computes `ss = Decapsulate(dk, ct)`, performs `MixKey(ss)`, and verifies the final tag. I MUST
discard `dk` and its X25519 private key once it has done so.

After message 2, both sides call Split:

- I sends with `k1` and receives with `k2`; R does the reverse;
- `handshake_hash` (`h`, 64 bytes) is kept for §4.3.

A receiver MUST close the connection when:

- message 1 is shorter than 1600 bytes, or message 2 is shorter than 1632 bytes;
- the X25519 secret is all zero (02 §2.2);
- `ek` fails the ML-KEM input check (02 §2.2);
- either tag of message 2 does not verify;
- either message carries a payload, that is, any bytes beyond those in the table.

A known-answer vector is in [`test-vectors/04-conjunction.json`](test-vectors/04-conjunction.json). The symmetric
state is also tested against the cacophony vector for `Noise_XX_25519_AESGCM_SHA512`, which exercises the same
hash, key truncation, nonce layout and split (`tests/CupriNet.UnitTests/NoiseKemTests.cs`).

*Reference:* `src/CupriNet.Noise/NoiseKemHandshakeState.cs`, `src/CupriNet.Noise/NoiseStates.cs`,
`src/CupriNet.Conjunction/NoiseConjunction.cs`.

**Why this is enough.** Anyone can complete this handshake with anyone, including a party sitting between two
others. Such a party holds two sessions with two different handshake hashes. Each end signs its own hash (§4.3), so
a binding carried from one session to the other fails to verify.

Conjunction v1, v2 and v3 are Buried ([05 §5.4](05-versioning.md)). v1 and v2 ran
`Noise_XX_25519_ChaChaPoly_SHA256`, over X25519 alone. v3 exchanged keys with ML-KEM-1024 alone, and its binding
was signed by an Ed25519 key alone. A node on any of them fails at the first length check, at the first tag, or at
the binding.

> **Resolved (OI-04.4):** received handshake payloads used to be decrypted and discarded, and message 1 accepted
> trailing bytes, which were mixed into `h`. No handshake payload is defined, and a receiver rejects any.

## 4.3 Identity binding

Each side proves possession of its long-term **Seal** (02 §2.1.1) by signing the handshake hash. Both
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
| bindingVersion | `u8` | `0x04`. A receiver MUST reject any other value. `0x01`–`0x03` are retired formats |
| network | `string` | the overlay name (Concordium). Peers MUST agree on it exactly |
| sealPublicKey | `bytes<len>` | the composite Seal public key, 2624 bytes |
| minOrdinal | `varuint` | lowest Conjunction version supported, ≤ 65,535 |
| maxOrdinal | `varuint` | highest Conjunction version supported, ≤ 65,535 |
| signature | `bytes<len>` | 4691 bytes, see below |
| targetTag | `bytes<len>` | empty, or 32 bytes on a Pilgrimage (10 §10.2.3). A receiver MUST treat a missing field as empty |

```
signed_message = "cuprinet/conjunction/binding/v4" ‖ handshake_hash (64) ‖ u16(minOrdinal) ‖ u16(maxOrdinal)
signature      = Seal.Sign(seal_private_key, signed_message)
```

The label is 31 bytes of raw ASCII with no length prefix, so the signed message is 99 bytes. It keeps a binding
signature from ever being valid as anything else the Seal signs.

`minOrdinal` and `maxOrdinal` are the node's supported range, `[4, 4]`.

The signature does not cover `network` or `targetTag`. The encrypted channel protects both, and `h` is unique to
the session.

### 4.3.3 Refusal

| Field | Type |
|---|---|
| marker | `u8` = `0xFF` |
| reason | `string` (UTF-8, human-readable) |

R MAY send a refusal instead of its binding when it has no identity to present for I's request. It then closes. The
only refusal currently defined is `"no such Shrine at this endpoint"`.

### 4.3.4 Verification

A receiver MUST perform these checks in order, and MUST close the Vessel on the first failure:

1. the first byte is `0x04` (or `0xFF`, which means a refusal: report it and close);
2. the binding parses, and each ordinal is ≤ 65,535;
3. `network` equals the receiver's own network name (byte-exact);
4. `minOrdinal ≤ maxOrdinal`;
5. `signature` verifies over `signed_message` under `sealPublicKey`;
6. if the receiver expects a particular peer, `SHA-384(sealPublicKey)` equals that peer's Sigil. This is how pinning
   works for a known peer, a Shrine Signet or a relay;
7. CupriMark negotiation of the `conjunction` component over `[minOrdinal, maxOrdinal]` succeeds ([05](05-versioning.md)).

The peer's identity is `SHA-384(sealPublicKey)`.

*Reference:* `src/CupriNet.Conjunction/NoiseConjunction.cs`.

> **Resolved (OI-04.5):** the signed message begins with a domain-separation label.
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
