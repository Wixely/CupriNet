# 8. Channels (Arcanum, Layer 2)

> **Status: Draft.** Describes the reference implementation at commit `8a35e12`.

An **Arcanum** is a channel: a group of members who share a **Watchword**. Members find each other through the
overlay ([07](07-overlay.md)) and then talk **directly**. Channel content is never relayed through a third node. That
holds by construction: no part of the protocol forwards streams 2–4. No field on the wire enforces it.

## 8.1 Watchword

Text form: `Appellation "#" [ Hardener "." ] base64url(Obscuration)`.

| Part | Rule |
|---|---|
| Appellation | normalised to Unicode NFC; non-empty; at most 256 UTF-16 code units; contains no `#`; case- and whitespace-sensitive |
| Hardener | optional. A decimal ordinal of the `watchword` component ([05 §5.4](05-versioning.md)), `2` or above, with no leading zero. Absent means ordinal 1 |
| Obscuration | 16–64 random bytes; written as unpadded base64url |

Parsing splits on the **last** `#`. A name that still contains `#` is rejected. What follows the `#` is split on
its first `.`, if it has one; `.` is not a base64url character.

| Ordinal | Hardener | Written as |
|---|---|---|
| 1 | Argon2id | `Appellation#Obscuration`. The mark `1.` MUST be rejected: the default has one spelling |
| 2 | PBKDF2-HMAC-SHA-512 | `Appellation#2.Obscuration` |

A receiver MUST reject a Watchword whose ordinal it does not accept (05 §5.2). The hardener is part of the
channel: the same Appellation and Obscuration under another hardener is a different channel (§8.2). It is chosen
by whoever creates the channel and cannot be negotiated between members, because it decides where the channel is
found.

*Reference:* `src/CupriNet.Arcanum/Watchword.cs`.

> **Open (OI-08.1):** the length unit (UTF-16 units), the Unicode version used for NFC, the handling of lone
> surrogates (the reference throws rather than rejecting), and base64url padding/whitespace are implementation-defined.

## 8.2 Key schedule

```
ordinal 1:  materivane = Argon2id(password = UTF-8(NFC(Appellation)), salt = Obscuration,
                                  m = 65536 KiB, t = 3, p = 1, version = 0x13, L = 32)

ordinal 2:  materivane = PBKDF2-HMAC-SHA-512(password = UTF-8(NFC(Appellation)), salt = Obscuration,
                                             c = 600000, L = 32)

subkey(label) = HKDF-SHA384(ikm = materivane, salt = "", info = label, L = 32)
```

| Subkey | info label | Use |
|---|---|---|
| Ascendant | `cuprinet/arcanum/ascendant/v1` | the channel's overlay routing key **and** its ChannelId |
| GlyphKey | `cuprinet/arcanum/glyph/v1` | derives the rotating discovery tag (§8.3) |
| ConcordKey | `cuprinet/arcanum/concord/v1` | Consecration and session-key derivation (§8.4) |
| VeilKey | `cuprinet/arcanum/veil/v1` | derived but **unused** |

The parameters of each hardener are fixed by the protocol. Changing them creates a different channel.

PBKDF2 is far cheaper to attack with dedicated hardware than Argon2id, so a channel on ordinal 2 leans harder on
the length of its Obscuration. It exists for deployments that may only use it.

*Reference:* `src/CupriNet.Arcanum/ArcanumKeys.cs`, `src/CupriNet.Alembic.BouncyCastle/BouncyCastleSuite.cs`.

> **Open (OI-08.2):** VeilKey is derived but never used. Either specify a use for it or drop it.

## 8.3 Glyph (rotating discovery tag)

```
epoch     = floor(unix_seconds / 600)
glyph(e)  = HKDF-SHA384(ikm = GlyphKey, salt = u64(e), info = "cuprinet/arcanum/glyph-token/v1", L = 32)
window    = { glyph(e−1), glyph(e), glyph(e+1) }
```

A Glyph lets members find each other's advertisements without revealing the channel to overlay nodes that don't know
the Watchword. *Reference:* `src/CupriNet.Arcanum/Glyph.cs`.

## 8.4 Consecration (channel key confirmation)

Consecration runs on **stream 2** of a Channel session, after the Conjunction and the preamble (07 §7.2). It proves
that both peers know the same Watchword and derives a session key. It is **not** a Noise handshake.

### 8.4.1 Messages

**Hello**

| Field | Type | Notes |
|---|---|---|
| type | `u8` | `1` |
| envelope | `u8` | `1`: the message format, not the CupriMark ordinal |
| min | `varuint` | `consecration` range (currently `[3, 3]`), ≤ 65,535 |
| max | `varuint` | ≤ 65,535 |
| epoch | `u64` | `floor(unix_seconds / 600)` |
| nonce | `bytes<len>` | 16 random bytes |

**Confirm**

| Field | Type |
|---|---|
| type | `u8` = `2` |
| tag | `bytes<len>`, 32 bytes |

**Refuse**

| Field | Type |
|---|---|
| type | `u8` = `3` |

A receiver MUST reject a Hello whose nonce is not 16 bytes and a Confirm whose tag is not 32 bytes.

### 8.4.2 Flow

```
 Initiator                               Responder
   │ ── Hello ───────────────────────────▶ │  responder checks |epoch_I − epoch_R| ≤ 1
   │ ◀────────────────────────── Hello ─── │  initiator checks the same
   │ ── Confirm(tag_I) ──────────────────▶ │  responder verifies tag_I
   │ ◀────────────────────── Confirm(tag_R)│  sent only if tag_I verified; otherwise Refuse
   │ verify tag_R                          │
```

Both sides negotiate `consecration` from the two ranges ([05](05-versioning.md)). The **initiator's** epoch is the
session's epoch.

The responder MUST verify the initiator's tag before sending its own, and MUST NOT send its tag if that fails. A
side that abandons the handshake — an epoch outside the window, or a tag that does not verify — SHOULD send Refuse,
so that the other side fails at once and not at its timeout. Refuse carries no reason.

Nothing else may be sent until the Consecration ends: from its first Hello until it has verified the other side's
tag, a side MUST NOT send a frame on any other stream, and a side that receives one MUST abandon the handshake. A
peer that has something to say early holds it until then; that buffering is the sender's affair, not the
protocol's.

### 8.4.3 Transcript and keys

```
neg_digest = CupriMark TranscriptBinding digest for "consecration"   ; 05 §5.3; SHA-256, 32 bytes
transcript = SHA-384( bytes(neg_digest) ‖ bytes(Ascendant) ‖ u64(initiator_epoch) ‖ u64(responder_epoch)
                    ‖ bytes(initiator_sigil) ‖ bytes(responder_sigil)
                    ‖ bytes(initiator_nonce) ‖ bytes(responder_nonce) )

tag_I       = HKDF(ConcordKey, salt = transcript, info = "cuprinet/arcanum/consecration/initiator/v1", 32)
tag_R       = HKDF(ConcordKey, salt = transcript, info = "cuprinet/arcanum/consecration/responder/v1", 32)
session_key = HKDF(ConcordKey, salt = transcript, info = "cuprinet/arcanum/veil-session/v1",           32)
```

This is Consecration v3. `transcript` is 48 bytes, and `HKDF` is HKDF-SHA-384. The sigils are the two peers'
**overlay** Sigils, 48 bytes each, as authenticated by the Conjunction. Tags MUST be compared in
constant time. The session key is not used to seal anything itself: each rite derives its own keys from it
(09 §9.1).

The initiator has to send its tag first, so a responder that does not hold the Watchword still receives one value
derived from it. That gives it nothing the channel's published Glyph (§8.3) does not already give anyone: one
Argon2id-priced guess per attempt.

That a Watchword can be guessed at all — offline, against the Glyph — is **by design**. The Watchword is the
channel's whole credential and its discovery key at once, and its strength is the responsibility of whoever
creates it: a generated Watchword carries at least 16 random bytes (§8.1) and cannot be guessed, and one chosen
weaker is as weak as it was chosen to be. No password-authenticated key exchange is planned.

*Reference:* `src/CupriNet.Arcanum/ConsecrationHandshake.cs`.

> **Resolved (OI-08.3):** lengths are checked, both epochs are in the transcript and each side bounds the other's,
> the responder verifies before it answers, and a failure is signalled. That a frame on any other stream aborts the
> handshake is now the rule, above.

## 8.5 Ownership and admission

A channel MAY have an **owner** and an access mode:

| AccessMode | Value | Admission |
|---|---|---|
| Aperture | 0 | anyone with the Watchword |
| Sanction | 1 | owner or Investiture holder |
| Sealed | 2 | owner or Investiture holder |
| Anarch | 3 | anyone with the Watchword (no owner) |

> **Open (OI-08.4):** Sanction and Sealed are handled identically. Define the difference or merge them.

### 8.5.1 ChannelDescriptor (signed body)

| Field | Type |
|---|---|
| version | `u8` (CupriMark `channel-descriptor`, currently 3) |
| channelId | `bytes<len>` (the Ascendant) |
| ownerPublicKey | `bytes<len>` (composite Seal public key, 2624 bytes) |
| accessMode | `u32` |
| createdAt | `u64` |
| policyVersion | `u32` |

Signed by the owner with the composite Seal (signature 4691 bytes). `HashOf(descriptor) = SHA-384(body)`, 48 bytes.
**There is no wire encoding for the full signed document.** Descriptors are distributed out of band.
**Open (OI-08.5).**

### 8.5.2 Investiture (membership credential)

| Field | Type |
|---|---|
| version | `u8` (CupriMark `investiture`, currently 3) |
| channelId | `bytes<len>` |
| memberSealPublicKey | `bytes<len>` (2624 bytes) |
| roles | `u32` flags: `1` Member · `2` Steward · `4` Magister |
| notBefore | `u64` |
| notAfter | `u64` |
| serial | `u64` |
| issuerPublicKey | `bytes<len>` (2624 bytes) |
| signature | `bytes<len>` (4691 bytes: the issuer's Seal over `"cuprinet/investiture/v<version>" ‖ 0x00 ‖` all preceding fields) |

Valid if: the version is accepted, the channelId matches, the issuer is the descriptor's owner,
`notBefore ≤ now ≤ notAfter`, and the signature verifies.

> **Open (OI-08.6):** roles, serial (revocation) and policyVersion have no defined semantics. Only the founding owner
> can issue: the ascension chain is not consulted during admission.

### 8.5.3 Ascension (ownership transfer)

An AscensionLink body is `bytes(channelId) ‖ u64(reign) ‖ bytes(newOwnerPublicKey) ‖ bytes(previousHash)`, signed by
the current owner with the composite Seal: `newOwnerPublicKey` is 2624 bytes and the signature 4691. The hash of
a link is `SHA-384(body)`, so `previousHash` is 48 bytes. A chain resolves from the descriptor (reign 0). Each
link MUST:

- increment `reign` by exactly 1;
- reference the previous element's hash.

Chains are limited to 4,096 links. A **schism** is two valid chains of the same length that end in different owners.
The reference implementation detects schisms but does not resolve them.

> **Open (OI-08.7):** links have no version byte and no wire encoding. The ROADMAP describes "accepted schism", which
> is unimplemented.

### 8.5.4 Admission exchange (stream 2, after Consecration)

This exchange runs only when the channel is Sanction or Sealed and both sides are configured for it.

```
commitment(role) = SHA-384( string("cuprinet/admission/v2") ‖ string(role) ‖ bytes(channelId) ‖ bytes(session_key) )
claim            = bytes(persona_public_key) ‖ u8 tag ‖ [tag = 1: bytes(investiture)]
                   ‖ bytes(Seal.Sign(persona, commitment(own role)))
```

The commitment is 48 bytes. `persona_public_key` is 2624 bytes and the signature 4691.

`role` is `"initiator"` or `"responder"`: the signer's role in the Consecration. `tag` is `0` when the persona is the
owner, and `1` when an Investiture follows. The initiator sends its claim first.

Each side signs the commitment for **its own** role, and MUST verify the peer's signature against the commitment for
the **other** role before checking the claim against the descriptor. A claim sent back to the side that made it
therefore does not verify. Two peers MAY present the same persona (one member on two devices).

> **Resolved (OI-08.8):** in Consecration v1 both sides signed one shared commitment and the responder received first,
> so a responder that knew the Watchword but held no Investiture could echo the initiator's own claim back and be
> admitted. Since Consecration v2 the signer's role is in the commitment.
>
> **Open (OI-08.9):** whether admission runs is a local setting that is not signalled. A mismatched pair deadlocks or
> fails with a stream error.

## 8.6 Decree (channel advertisement)

A member advertises that it serves a channel by publishing a Decree to the overlay nodes closest to the channel's
Ascendant ([07 §7.3](07-overlay.md), PUBLISH).

| Field | Type | Notes |
|---|---|---|
| version | `u8` | CupriMark `decree` (currently 3) |
| glyph | `bytes<len>` | 32 bytes (§8.3) |
| providerSealPublicKey | `bytes<len>` | the provider's **overlay** Seal, 2624 bytes |
| endpoints | beacon list | ≤ 8 |
| expiresAt | `u64` | Unix seconds |
| sequence | `u64` | higher replaces lower for the same provider |

The Decree is wrapped in the 06 §6.2 envelope and signed by the provider's overlay Seal. A searcher MUST check the
signature, the version, `now ≤ expiresAt`, and that `glyph` is in the current window.

Holder limits (informative): at most 8 providers per glyph, at most 4,096 glyphs, and a maximum lifetime of 3,600 s.
A holder rejects a Decree with `expiresAt > now + 3600`.

*Reference:* `src/CupriNet.Arcanum/Decree.cs`, `src/CupriNet.Arcanum/DecreeStore.cs`,
`src/CupriNet.Arcanum/Ownership.cs`.

> **Open (OI-08.10):** the reference publisher sets exactly a 1 h lifetime, so any clock skew where the publisher is
> ahead makes holders reject it, while the PUBLISH still answers Ok (OI-07.7). A Decree stops matching lookups once
> its glyph leaves the ±1 epoch window (about 20 min), and nothing republishes it.
