# 2. Cryptography (Alembic)

> **Status: Draft.** Describes the reference implementation at commit `8a35e12`.

CupriNet uses one fixed cipher suite. There is no in-band algorithm negotiation. The protocol changes algorithms
only through a new CupriMark version of the component that uses them ([05](05-versioning.md)).

## 2.1 Primitives

| Role | Algorithm | Sizes | Reference |
|---|---|---|---|
| Signature ("Seal") | composite: Ed25519, pure (RFC 8032, no context, no prehash), together with ML-DSA-87 (FIPS 204), pure, empty context, hedged | private key 64 · public key 2624 · signature 4691 (§2.1.1) | `src/CupriNet.Alembic.BouncyCastle/BouncyCastleSuite.cs` (`Ed25519MLDsa87Seal`); `ISealScheme` in `src/CupriNet.Alembic/CryptoPrimitives.cs` |
| Key encapsulation (Conjunction) | ML-KEM-1024 (FIPS 203) | encapsulation key 1568 · ciphertext 1568 · shared secret 32 | `BouncyCastleSuite.cs` (`MLKem1024`) |
| Key agreement (Conjunction) | X25519 (RFC 7748) | private 32 · public 32 · shared 32 | `BouncyCastleSuite.cs` (`X25519KeyAgreement`) |
| AEAD | AES-256-GCM (SP 800-38D) | key 32 · nonce 12 · tag 16; output = ciphertext ‖ tag | `BouncyCastleSuite.cs` (`Aes256GcmAead`); `ConstantTimeAes256Gcm.cs` where the CPU has no AES-NI |
| Hash | SHA-384; SHA-512 in the Conjunction handshake | 48 / 64 | `src/CupriNet.Alembic/BclPrimitives.cs` |
| Short hash | the leading bytes of SHA-384, where a value has a fixed field of 32 bytes or fewer | 32 or fewer | `src/CupriNet.Abstractions/ShortDigest.cs` (the 32-byte form) |
| MAC | HMAC-SHA-384 (the Toll cookie, which keeps the first 16 bytes) | 48 | `src/CupriNet.Conjunction/Toll.cs` |
| KDF | HKDF-SHA-384 (RFC 5869); HKDF-SHA-512 in the Conjunction handshake. An empty salt means HashLen zero bytes. `1 ≤ L ≤ 255 × HashLen` | — | `BclPrimitives.cs` |
| Password hardening (Watchword ordinal 2) | PBKDF2-HMAC-SHA-512 (SP 800-132), 600,000 iterations | output length set by the caller | `src/CupriNet.Alembic/BclPrimitives.cs` (`Pbkdf2Hardener`) |
| Password hardening (Watchword ordinal 1) | Argon2id, version `0x13`, m = 65,536 KiB, t = 3, p = 1 | output length set by the caller | `BouncyCastleSuite.cs` (`Argon2idHardener`) |

In this specification, `HKDF(ikm, salt, info, L)` means HKDF-Extract-then-Expand with those arguments, over SHA-384
unless stated.

The Conjunction has one handshake ([04 §4.2](04-conjunction.md)). It exchanges keys twice over, with ML-KEM-1024
and with X25519, and mixes both secrets into the session: the session stands if either does. It and the transport
it sets up use AES-256-GCM and SHA-512. Every layer above the transport uses SHA-384, HKDF-SHA-384 and AES-256-GCM.

Public-key cryptography is paired in the same way throughout: the handshake's key exchange is ML-KEM-1024 with
X25519, and the Seal is ML-DSA-87 with Ed25519 (§2.1.1). Neither classical algorithm is ever used alone.

The protocol does not use ChaCha20-Poly1305 or `Noise_XX`. The reference implementation keeps `Noise_XX` only to
run published Noise test vectors, and ChaCha20-Poly1305 only for those vectors and to open data stored by an
earlier build.

The protocol does not use SHA-256, with two exceptions. The DTLS certificate fingerprint of a WebRTC endpoint is
SHA-256: it is the browser's ([11 §11.7](11-traversal.md)). The digest CupriMark computes for its negotiation
transcript binding and its catalogue id is SHA-256: it is the CupriMark library's ([05 §5.3](05-versioning.md)).

### 2.1.1 The composite Seal

A Seal is an Ed25519 key together with an ML-DSA-87 key.

| Value | Bytes | Layout |
|---|---|---|
| private key, as stored | 64 | Ed25519 seed (32) ‖ ML-DSA seed ξ (32) |
| public key | 2624 | Ed25519 public key (32) ‖ ML-DSA-87 public key (2592) |
| signature | 4691 | Ed25519 signature (64) ‖ ML-DSA-87 signature (4627) |

Both halves sign the same message bytes. ML-DSA is used in pure mode with an empty context, and is hedged
(randomised).

## 2.2 Verification rules

- A Seal verifier MUST return failure when a public key is not exactly 2624 bytes or a signature is not exactly
  4691 bytes. It MUST require both halves to verify.
- An implementation MUST NOT accept an AEAD ciphertext whose tag fails to verify, and MUST NOT release any
  plaintext from it.
- AES-GCM is used only with a 256-bit key, a 96-bit nonce and a 128-bit tag.
- An X25519 shared secret that is all zero MUST be treated as a failure. A low-order public key produces one
  whatever the private key is.
- An ML-KEM encapsulator MUST reject an encapsulation key that is not exactly 1568 bytes or that fails the
  FIPS 203 §7.2 modulus check. A decapsulator MUST reject a ciphertext that is not exactly 1568 bytes. It MUST NOT
  signal any other failure: a ciphertext that was altered yields an unrelated secret (implicit rejection).

> **Open (OI-02.1):** verification strictness of the Ed25519 half is currently whatever BouncyCastle 2.6.2 does:
> cofactored or cofactorless checks, rejection of non-canonical `S`/`R`/`A`, and handling of small-order keys.
> Independent implementations will disagree on edge cases unless the spec pins a rule set. Proposal: RFC 8032
> §5.1.7 with canonical `S` required and small-order `A` rejected.
>
> **Resolved (OI-02.2):** an all-zero X25519 output was not explicitly rejected. It now is: a handshake whose
> X25519 secret is all zero is a handshake failure (04 §4.2).

## 2.3 Identities derived from keys

| Name | Definition |
|---|---|
| **Sigil** | `SHA-384(seal_public_key)`, 48 bytes, over the 2624-byte composite public key. A node's overlay identity. |
| **Signet sigil** | same construction over a Shrine's separate key ([10](10-shrines.md)) |

*Reference:* `src/CupriNet.Abstractions/Sigil.cs`.

## 2.4 Domain separation

Every signature and KDF use is listed here. All strings are UTF-8 with no terminator unless shown.

| Use | Construction | Defined in |
|---|---|---|
| Identity binding signature | Seal over `"cuprinet/conjunction/binding/v4" ‖ h ‖ u16(min) ‖ u16(max)`, label raw | [04 §4.3.2](04-conjunction.md) |
| Shrine target tag | HKDF-SHA-384 info `"cuprinet:shrine-target:v1"` | [10 §10.2.3](10-shrines.md) |
| Rite author signature | Seal over `SHA-384("cuprinet/rite/" ‖ domain ‖ 0x00 ‖ content)`, the full 48 bytes; domain ∈ {`reliquary`, `conduit`} | [09](09-rites.md) |
| CupriMark negotiation binding | `"cuprimark/negotiation/v1"`; the digest is SHA-256 (§2.1) | [05](05-versioning.md) |
| Node routing key | the first 32 bytes of `SHA-384("cuprinet/ascendant/v1" ‖ key)`, label raw (not length-prefixed) | [07 §7.4](07-overlay.md) |
| Tribute PoW | `SHA-384("cuprinet/tribute/v1" ‖ subject ‖ nonce)`, label raw | [07 §7.8](07-overlay.md) |
| Channel subkeys | HKDF-SHA-384 info `cuprinet/arcanum/{ascendant,glyph,concord,veil}/v1` | [08 §8.2](08-channels.md) |
| Glyph | HKDF-SHA-384 info `cuprinet/arcanum/glyph-token/v1` | [08 §8.3](08-channels.md) |
| Consecration | HKDF-SHA-384 info `cuprinet/arcanum/consecration/{initiator,responder}/v1`, `cuprinet/arcanum/veil-session/v1` | [08 §8.4](08-channels.md) |
| Admission commitment | `SHA-384(string("cuprinet/admission/v2") ‖ string(role) ‖ …)`, label length-prefixed | [08 §8.5.4](08-channels.md) |
| Ferryman | handle `"cuprinet/ferryman/handle/v2"` (raw), over a rendezvous key; reserve `bytes("cuprinet/ferryman/reserve/v2")`, signed by that key | [11 §11.5](11-traversal.md) |
| Courier | handle `string("cuprinet/courier/handle/v1")`; reserve `string("cuprinet/courier/reserve/v1")`, signed by the rendezvous key; Tributes `string("cuprinet/courier/reserve-tribute/v1")` and `string("cuprinet/courier/request/v1")`; DTLS binding `string("cuprinet/courier/dtls-binding/v1")`. All length-prefixed | [12](12-courier.md) |
| Signed documents (Intonation, PeerRecord, Decree, ChannelDescriptor, Investiture, AscensionLink, Courier broker link, Courier invitation) | Seal over `label ‖ 0x00 ‖ body`, label raw; see the table below | [06 §6.2](06-identity-and-documents.md), [08](08-channels.md) |
| Veil keys | HKDF-SHA-384 info `cuprinet/arcanum/veil/{epistle,conduit,oracle,auspice}/{initiator,responder}/v1` | [09 §9.1](09-rites.md) |
| Reliable UDP connection id | `SHA-384("cuprinet/arq/connection/v1" ‖ sessionId)[0..8]`, label raw | [03 §3.4](03-transport.md) |

Signed-document labels. For a versioned document the label ends in the document's own `version` field, so the
version is under the signature twice: in the body and in the label.

| Document | Label |
|---|---|
| Intonation | `cuprinet/intonation/v<version>` (currently `v3`) |
| Decree | `cuprinet/decree/v<version>` (currently `v3`) |
| ChannelDescriptor | `cuprinet/channel-descriptor/v<version>` (currently `v3`) |
| Investiture | `cuprinet/investiture/v<version>` (currently `v3`) |
| PeerRecord | `cuprinet/peer-record/v1` (the record carries no version) |
| AscensionLink | `cuprinet/ascension/v1` (the link carries no version) |
| Courier broker link | `cuprinet/courier/broker-link/v<version>` (currently `v1`) |
| Courier invitation | `cuprinet/courier/invitation/v<version>` (currently `v1`) |

A verifier MUST build the signature input from the label for the document type it is verifying. The `0x00` ends the
label, so no label is a prefix of another label followed by a body.

> **Resolved (OI-02.3):** signed documents used to sign the bare body and were kept apart only because their
> layouts differed. Every Seal signature now begins with a label. Version 1 of each versioned document, which had
> none, is Buried ([05 §5.4](05-versioning.md)).
>
> **Open (OI-02.4):** the labels mix styles (`cuprinet:shrine-target:v1` vs `cuprinet/rite/…`). Pick one style before
> freeze.

## 2.5 Insecure suites

The reference implementation includes a test-only suite (`Simulacrum`) whose AEAD and signatures are no-ops. It
reports `IsSecure = false` and can never complete a Conjunction. A conforming implementation MUST NOT emit
signatures, documents or handshakes produced with a suite that does not provide the security properties above.

> **Resolved (OI-02.5):** the reference node used to check `IsSecure` only in the Conjunction, so a node configured
> with an insecure suite could mint documents before failing to handshake. It now refuses to start. The suite stays
> usable below the node, for codec tests.
