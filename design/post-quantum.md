# CupriNet post-quantum cryptography — design

**This note lists every public-key algorithm CupriNet uses and what replacing it with a post-quantum one would
break. It then proposes a two-phase migration: first a hybrid key exchange inside the Noise handshake, then hybrid
signatures for the Seal.**

> Status: proposal; nothing is implemented. The primitives are listed in
> [spec/02-cryptography.md](../spec/02-cryptography.md), the handshake in
> [spec/04-conjunction.md](../spec/04-conjunction.md), and versioning in [spec/05-versioning.md](../spec/05-versioning.md).

## Inventory

CupriNet's own code uses two public-key algorithms. Everything else is symmetric.

| Algorithm | Where | Quantum exposure |
|---|---|---|
| **X25519** | `NoiseHandshakeState` only (`ee`, `es`, `se`). Both the ephemeral and the "static" key are fresh per connection (`NoiseConjunction.cs:113`) | **Confidentiality.** Recorded handshakes can be decrypted once X25519 falls. Forward secrecy does not help: every key is derived from X25519. |
| **Ed25519** (the Seal) | Identity binding, every signed document (Intonation, PeerRecord, Decree, LanPresence, ChannelDescriptor, Investiture, AscensionLink), the rite author envelope, the admission claim, the Ferryman rendezvous key, Shrine Signets, catalogue signing | **Authenticity.** Old traffic stays confidential, but once Ed25519 falls anyone can forge a Seal. Every Sigil is the hash of an Ed25519 key, so these identities cannot be migrated after that point. |

Symmetric parts, all at 256 bits, which is adequate against known quantum attacks:

- ChaCha20-Poly1305;
- SHA-256 and SHA-512;
- HKDF-SHA256 and HMAC-SHA256;
- Argon2id;
- the Watchword → Arcanum → Consecration → Veil chain;
- the at-rest master key.

None of these change.

### What each layer relies on for confidentiality today

| Traffic | Protected by | Exposed if X25519 is broken? |
|---|---|---|
| Arcanum channel content (Epistle, Conduit, Oracle, Auspice) | Noise, plus the Veil inside it (derived from the Watchword) | Only to someone who also holds the Watchword |
| Overlay control, peer exchange, Relic transfers, Pilgrimage/Shrine rites (no Veil) | Noise only | **Yes** |
| Ferryman-relayed rendezvous | Noise only | **Yes** (metadata) |
| Tor transport | Tor's own crypto (ntor, classical), then Noise | Only through Noise |
| WebRTC transport | DTLS (classical ECDHE), then Noise | Only through Noise |

Noise runs over every transport, so making Noise hybrid protects content on all of them. The CupriTor and
CupriWebRTC packages are classical themselves. That exposes transport metadata only, and is out of scope here.

### Library support

`BouncyCastle.Cryptography` **2.6.2**, already pinned by `CupriNet.Alembic.BouncyCastle`, ships managed
`MLKem*`, `MLDsa*` and `SlhDsa*`. No new dependency is needed. It also keeps the suite 100% managed, which the
browser/WASM build needs. .NET 10's `System.Security.Cryptography.MLKem` / `MLDsa` depend on the platform crypto
library, so they are not an option there.

## Principles

- **Hybrid, not replacement.** Combine X25519 with ML-KEM, and Ed25519 with ML-DSA. The result is at least as strong
  as today if the new primitives or their implementations turn out to be flawed.
- **One fixed suite, still.** The hybrid suite becomes *the* suite. There is no in-band algorithm negotiation
  (02 §2). Algorithms change through a CupriMark Security bump, as they always have.
- **Hard cut.** Each phase Buries the previous ordinal, as Release B did. A node that accepts both would hand an
  attacker a downgrade to the classical one.

## Phase 1 — hybrid key exchange (Conjunction v3)

This removes the exposure of recorded traffic. It is the smaller phase: the change is local to Alembic and
`CupriNet.Noise`, and no document, identity or link changes.

### Handshake

Use the Noise **HFS** extension: KEM tokens `e1` and `ekem1` added to XX.

```
Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256

  -> e, e1
  <- e, ee, ekem1, s, es
  -> s, se
```

- `e1` is an ephemeral ML-KEM-768 encapsulation key. `ekem1` is the ciphertext, encrypted under the key from `ee`,
  and its shared secret goes through `MixKey`. The handshake hash `h` covers both, so the identity binding (§4.3)
  signs over a hybrid transcript and needs no change.
- The protocol name is longer than 32 bytes, so `h₀ = SHA-256(name)`. The spec's "exactly 32 bytes, unhashed" note
  goes away.
- The per-connection X25519 "static" key stays, which keeps the change to one token pair. Dropping it (NN-shaped)
  would save 96 bytes but rework the pattern; not proposed.

| Message | Today | Hybrid (ML-KEM-768) | Hybrid (ML-KEM-1024) |
|---|---|---|---|
| 1 | 32 | 32 + 1184 = **1216** | 1600 |
| 2 | 96 | 32 + 1104 + 48 + 16 = **1200** | 1664 |
| 3 | 64 | 64 | 64 |

Each message is one stream-0 frame. Reliable UDP already segments frames above its 1152-byte MSS (03 §3.4), and
DataChannel and Tor carry them whole. The Toll still comes first, so no KEM work is done for an unverified source.

### Code

- `CupriNet.Alembic`: add `IKem { EncapsulationKeySize; CiphertextSize; Generate(); Encapsulate(pk) → (ct, ss);
  Decapsulate(sk, ct) → ss }` and `ICryptoSuite.Kem`. The Simulacrum reports it unsupported, as it does
  `Agreement`.
- `CupriNet.Alembic.BouncyCastle`: implement `IKem` with `MLKemKeyPairGenerator`, `MLKemEncapsulator` and
  `MLKemDecapsulator`.
- `CupriNet.Noise`: add `E1` and `EKem1` tokens, and replace the single `DhLen` slicing with per-token lengths
  (`NoiseHandshakeState.cs:139-149`). Add an optional KEM-ephemeral factory for known-answer tests.
- `CupriNet.Marks`: `conjunction` v3 is a Security bump and v2 is Buried.
- Tests: there are no public cacophony vectors for this exact name, so generate our own fixed-seed vectors and keep
  them in `spec/test-vectors/`. Keep the existing XX known-answer test for the plain XX path.
- Spec: update 02 §2.1 (add ML-KEM), 04 §4.2 (pattern, name, sizes), and 05 §5.4.

## Phase 2 — hybrid signatures (the Seal)

This keeps identities and signed documents unforgeable. It is the larger phase, because a Seal's public key is
embedded in documents, links and identities.

### Construction

- **Seal** = Ed25519 key ‖ ML-DSA-65 key. A **signature** = Ed25519 signature ‖ ML-DSA-65 signature. Both
  halves MUST verify. Each half signs the same `label ‖ 0x00 ‖ body` (02 §2.4). ML-DSA uses an empty context, in
  pure mode.
- Sizes: public key 32 + 1952 = **1984 B**, signature 64 + 3309 = **3373 B**. The private key is stored as two
  32-byte seeds.
- **Sigil = SHA-256(hybrid public key)**, unchanged in form. Bech32 addresses, Signet addresses, routing keys,
  Ferryman handles and the Litany all stay 32 or 16 bytes. **Every Sigil changes value.**

### What breaks

**Decoder caps.** These reject keys over 64 bytes or signatures over 128 bytes. Replace each with a named size
from the suite.

- `PeerRecord.cs:115`
- `LanPresence.cs:92`
- `Decree.cs:98`
- `Ownership.cs:171`, `:178`
- `KnownPeer.cs:47`
- `RiteAuthor.cs:58`
- `CupriNode.cs:758` (admission)
- `FerrymanProtocol.cs:200`
- `BouncyCastleSuite` verifier (exactly 32 / 64)

Fields with no cap today should get the same bound:

- `IntonationCodec`
- the Conjunction binding
- `Relationship`

**Intonation links and QR.** An Intonation carries the inviter's key and signature, so it grows by about 5.3 kB, or
about 7 kB of base64 in `cuprinet://intone/…`. A QR code at ECC M holds at most 2331 bytes, so this no longer
fits, even with ML-DSA-44.

The proposed fix is a short link that carries the Sigil and beacons, with the signed Intonation fetched over the
Conjunction after connecting. The Conjunction already pins the Sigil (04 §4.3.4 step 6), so this loses no
authenticity. A full link stays available for copy and paste. This needs its own design.

**LAN presence.** The datagram grows from about 130 B to about 5.4 kB and would rely on IP fragmentation of a
broadcast. Proposed: announce the Sigil and port only (unsigned or MAC'd), and let the Conjunction authenticate.

**Overlay batch sizes.** The counts in these responses were sized for 32-byte keys:

- `MaxAugury` = 16 and `MaxLookupDecrees` = 16 → about 87 kB per response, above the 64 KiB DataChannel floor;
- `MaxRecordsPerExchange` = 32 → about 175 kB;
- `Pageant` roster = 8;
- `Constellation` = 2000 records → about 11 MB in memory.

Re-derive each count from a byte budget (design/transports-and-limits.md).

**Cover traffic.** Effigy decoys are at most 512 B (`EffigyMaxMessageBytes`), but an authored Epistle would be
about 5.4 kB, so the two would be distinguishable. Raise the decoy size distribution to match. Also update the
"few hundred bytes for a signed frame" note in `Conduit.cs:86-92`.

**Versions.** Every signed document moves to a new ordinal with its label (`cuprinet/<doc>/v3`), and the old one is
Buried. PeerRecord, AscensionLink and the rite author envelope have no version field. Their new key and signature
sizes make old and new incompatible anyway, but they should gain a version field in the same release
(OI-05.1 territory).

### Identity continuity

A new Seal means a new Sigil. Contacts, Shrine addresses, channel ownership and Ferryman reservations would all
have to be re-issued, as in Release B.

To carry identities across, a node could publish a one-off **migration link**: the new hybrid key, signed by both
the old Ed25519 Seal and the new one. Peers holding the old Sigil then re-pin. The channel-ownership chain already
has a similar construct, `AscensionLink`.

A migration link proves anything only while Ed25519 is still unforgeable. **Phase 2 should therefore follow
Phase 1 closely rather than wait.** Identities that never migrate in time can only be re-established out of band.

## Open decisions

1. **ML-KEM-768 or ML-KEM-1024.** 768 is the common default (Category 3). 1024 costs about 400 extra bytes per
   message and buys Category 5.
2. **ML-DSA-44, -65 or -87.** 65 is assumed above. 44 saves about 1.5 kB per signature, but QR still does not fit,
   so it does not change the design.
3. **Ship Phase 1 alone first?** It needs no identity re-issue, so it can go out on its own hard cut.
4. **Intonation link shape** for Phase 2 (short link + fetch, or something else).
5. **Catalogue signing** (`AlembicCatalogueSigning`) follows Phase 2 automatically, since it uses the suite.
   Nothing exchanges it yet (OI-05.2).
