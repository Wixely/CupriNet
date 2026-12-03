# CupriNet post-quantum cryptography — design

**This note adds a suite built only from CNSA 2.0 algorithms, in which nothing depends on a classical public-key
algorithm for confidentiality or authenticity. The classical suite stays alongside it and is phased out over time.
The note lists every public-key use, says what the new suite breaks, and stages it in two phases. The handshake
goes first.**

> Status: Phase 1 is implemented (Conjunction v3). Of Phase 2, the pieces that change nothing on the wire are in:
> the composite Seal and the SHA-384, HKDF-SHA-384 and PBKDF2 primitives exist in the suite, a Watchword can name
> its hardener, and decoder limits come from one definition (`SealLimits`). Nothing signs with the composite Seal
> yet. The rest of Phase 2 is a proposal. The current primitives are in
> [spec/02-cryptography.md](../spec/02-cryptography.md), the handshake in
> [spec/04-conjunction.md](../spec/04-conjunction.md), and versioning in [spec/05-versioning.md](../spec/05-versioning.md).

## Target suite

The design assumes every classical public-key algorithm is broken. Key establishment in the new suite is
therefore **pure post-quantum**: a classical half would add bytes and code, and protect nothing. The Seal is the
exception. It keeps an Ed25519 key next to the ML-DSA one, because a node has one identity covering both (see
Phase 2). The new suite runs **alongside** the classical one (see *Principles*).

| Role | Today | Target (CNSA 2.0) | Phase |
|---|---|---|---|
| Key establishment | X25519 | **ML-KEM-1024** (FIPS 203) | 1 |
| Signature (the Seal) | Ed25519 | **ML-DSA-87** (FIPS 204), with Ed25519 alongside in the same Seal | 2 |
| AEAD | ChaCha20-Poly1305 | **AES-256-GCM** | 1 (Noise), 2 (Veil, at rest) |
| Hash | SHA-256 | **SHA-384**; **SHA-512** inside Noise, which defines no SHA-384 | 1 (Noise), 2 (elsewhere) |
| MAC / KDF | HMAC / HKDF-SHA256 | **HMAC / HKDF-SHA-384** | 2 |
| Password hardening | Argon2id | **PBKDF2-HMAC-SHA-512** (SP 800-132); Argon2id still allowed, per channel (Phase 2) | 2 |
| Catalogue / release signing | Ed25519 | ML-DSA-87; LMS (SP 800-208) optional | 2 |

Library: `BouncyCastle.Cryptography` **2.6.2**, already pinned, ships managed ML-KEM (`MLKem*`), ML-DSA
(`MLDsa*`), AES-GCM and HKDF. No new dependency is needed. .NET 10's `MLKem` / `MLDsa` classes wrap the platform
crypto library and do not exist in the browser, so the suite stays on BouncyCastle.

## Inventory

| Algorithm | Where | If broken |
|---|---|---|
| **X25519** | `NoiseHandshakeState` only. Both the ephemeral and the "static" key are fresh per connection (`NoiseConjunction.cs:113`) | **Confidentiality.** Recorded sessions can be decrypted after the fact. Forward secrecy does not help, because every key comes from X25519. |
| **Ed25519** (the Seal) | Identity binding, every signed document (Intonation, PeerRecord, Decree, LanPresence, ChannelDescriptor, Investiture, AscensionLink), the rite author envelope, the admission claim, the Ferryman rendezvous key, Shrine Signets, catalogue signing | **Authenticity.** Anyone can forge any Seal: impersonate a peer or Shrine, forge links, channel ownership and overlay records. |

The symmetric primitives are not broken by this assumption: ChaCha20-Poly1305, SHA-256/512, HKDF, HMAC, Argon2id,
the Watchword → Arcanum → Consecration → Veil chain, and the at-rest master key. They change only because CNSA 2.0
names AES-256 and SHA-384/512.

### Who protects what today

| Traffic | Protected by | Exposed if X25519 is broken? |
|---|---|---|
| Arcanum channel content (Epistle, Conduit, Oracle, Auspice) | Noise, plus the Veil inside it (from the Watchword) | Only to someone who also holds the Watchword |
| Overlay control, peer exchange, Relic, Pilgrimage/Shrine rites (no Veil) | Noise only | **Yes** |
| Ferryman rendezvous | Noise only | **Yes** (metadata) |

## Transports and the browser

CupriNet does not trust its transports. Noise and the identity binding run end to end over every one of them:
TCP, reliable UDP, Tor and the WebRTC DataChannel. A post-quantum Noise therefore protects content and peer identity
whatever the transport's own crypto is.

What the transport's own crypto still decides:

| Layer | Its crypto | If classical is broken |
|---|---|---|
| **WebRTC DTLS** (browser and CupriWebRTC) | ECDHE plus certificate fingerprints. CupriWebRTC's BouncyCastle DTLS 1.2 fallback is classical | The DTLS layer is transparent to an attacker: SCTP framing and DataChannel labels show. Content and identities are still under Noise. **No browser PQ support is needed for content.** |
| **Tor** (CupriTor) | ntor, Ed25519 onion addresses | Tor's anonymity is gone: recorded circuits can be unwrapped, and onion addresses can be impersonated. Impersonation fails at the Conjunction, which pins the Sigil. Content stays under Noise. **Anonymity against a recording adversary cannot be promised over Tor** until Tor itself changes. |
| **The hosted web page** that delivers the browser client | HTTPS: key exchange is already hybrid ML-KEM in current major browsers, but server certificates are classical (WebPKI) | Passive recording of the page load is safe. **An active attacker who can forge a classical certificate can serve a modified client**, and the modified client defeats everything above it. CupriNet cannot fix this from inside the page. |

So the browser does not need to support any PQ algorithm. The browser client runs CupriNet's own managed code
(CupriFace, WASM), which brings ML-KEM and ML-DSA with it.

The browser's weak points are elsewhere:

1. **Code delivery** (the row above). Until browsers accept post-quantum certificates, only a native client
   (signed with ML-DSA or LMS, installed out of band) is safe against an active attacker.
2. **AES in WASM.** BouncyCastle uses AES-NI and PCLMULQDQ where the CPU exposes them. WASM exposes neither, so
   there it falls back to table-based AES and GHASH, which leak through cache timing.

   WebCrypto's AES-GCM is native and constant-time. It is asynchronous, though, and `IAead` is synchronous.
   The browser suite therefore needs one of two things:
   - an async AEAD seam over WebCrypto; or
   - a constant-time (bitsliced) managed AES-GCM.

   *See open decision 1.* ChaCha20 does not have this problem, which is the cost of CNSA's AES requirement in a
   browser.

## Principles

- **Both suites, side by side.** A node speaks the classical protocol and the post-quantum one. This is not a hard
  cut: a node that has not been upgraded keeps working with one that has.
- **The best one both ends speak, always.** Two nodes that both speak the post-quantum version never settle for
  the classical one, and nothing on the path can make them.
- **Post-quantum is the floor; a bridge keeps the classical one.** The post-quantum version is a CupriMark
  Security bump, so a node left to itself refuses classical-only peers. A node carries a *bridge*, a CupriMark
  floor override, to keep accepting them. The bridge is on by default (`ConjunctionPolicy.Bridged`).
- **A node may drop the bridge.** It then refuses peers that are classical only (`ConjunctionPolicy.PostQuantumOnly`).
  A node that speaks both still connects to it.
- **Phase-out needs no release.** A bridge can carry an end date (`ConjunctionPolicy.BridgedUntil`). After it the
  node behaves as if it had none. Retiring the classical version for good is still done by Burying its ordinal.
- **No algorithm menu.** Each CupriMark version fixes its algorithms. What is negotiated is the version.

A connection to a classical-only peer is exactly as exposed as it is today. Supporting both protects nothing on
those connections; it only avoids cutting them off.

## Phase 1 — post-quantum handshake (Conjunction v3) — implemented

This removes the confidentiality exposure between any two nodes that speak v3. The change stays inside Alembic,
`CupriNet.Noise` and `CupriNet.Conjunction`. No document, identity or link changes. The identity binding stays
Ed25519 until Phase 2.

### Speaking both

Conjunction v2 (Noise_XX over X25519) stays Active next to v3. The version cannot be negotiated the usual way,
because the ranges are exchanged *inside* the encrypted channel, after the handshake. So the first message carries
the offer:

- A node that speaks both sends the Noise_XX first message with its ML-KEM key as the Noise payload: 32 + 1568
  bytes.
  - A v2-only responder already tolerates a payload there, so it reads an ordinary Noise_XX message and answers
    it (96 bytes).
  - A responder that speaks v3 answers the ML-KEM key instead (1584 bytes).
  - The initiator tells which by the length of the answer.
- A node with no bridge sends the ML-KEM key alone, and refuses a 32-byte first message.

Downgrade is stopped twice:

- Noise_XX hashes its payload, so removing the key on the way breaks the v2 handshake.
- Both version ranges are signed in the bindings. A node closes the connection if the two ranges share v3 but v2
  ran.

`conjunction` v3 is a **Security** bump, so the catalogue's floor is 3. The bridge is the floor override that
brings it back to 2. Negotiation, the downgrade check and the handshake a node offers all read the same policy.

### Handshake

The XX "static" keys are fresh per connection and authenticate nothing; identity comes only from the binding
(04 §4.3). XX therefore collapses to a single ephemeral KEM exchange:

```
CupriNet_KEMNN_MLKEM1024_AESGCM_SHA512

  -> e          initiator: fresh ML-KEM-1024 encapsulation key (1568 B), MixHash(e)
  <- ekem       responder: (ct, ss) = Encapsulate(e); sends ct (1568 B); MixHash(ct); MixKey(ss);
                then EncryptAndHash(empty payload)
```

- This is Noise's symmetric state (`MixHash`, `MixKey`, `EncryptAndHash`, `Split`, revision 34) driven by a KEM
  token, the PQNoise construction. It is not a registered Noise name, so the spec defines the name above.
  The name is 38 bytes, shorter than the hash, so `h₀` is the name zero-padded to 64 bytes.
- AESGCM follows Noise §12.3: the nonce is 32 zero bits followed by a 64-bit **big-endian** counter. (ChaChaPoly's
  counter was little-endian.)
- `h` becomes **64 bytes**. The identity binding signs it unchanged in form, and its label moves to
  `cuprinet/conjunction/binding/v3`.
- Authentication is the binding: each side signs `h`. An attacker in the middle produces different `h` values on
  the two sides, and the signatures fail. This is the same SIGMA-style argument as today, without the redundant
  static DH.
- **Forward secrecy:** the KEM key pair is per connection and is discarded after `Split`.

| Message | Today | Phase 1 |
|---|---|---|
| 1 | 32 | **1568** |
| 2 | 96 | 1568 + 16 = **1584** |
| 3 | 64 | — (removed) |

The initiator now sends its binding right after message 2, so the handshake loses one message and gains no round
trip. Reliable UDP already segments frames above its 1152-byte MSS. DataChannel and Tor carry them whole. The Toll
still comes first, so no KEM work is done for an unverified source.

### Code

- `CupriNet.Alembic`: add `IKem { EncapsulationKeySize; CiphertextSize; SharedSecretSize; Generate();
  Encapsulate(ek) → (ct, ss); Decapsulate(dk, ct) → ss }` and `ICryptoSuite.Kem`. The Simulacrum reports it
  unsupported. `IKeyAgreement` stays only as long as something uses it.
- `CupriNet.Alembic.BouncyCastle`: implement ML-KEM-1024 with `MLKemKeyPairGenerator`, `MLKemEncapsulator` and
  `MLKemDecapsulator`. Add AES-256-GCM for Noise. Noise also needs SHA-512 and HMAC-SHA-512.
- `CupriNet.Noise`: parameterise `NoiseSymmetricState` and `NoiseCipherState` by hash and cipher (SHA-512,
  AESGCM nonce layout). Add the KEM pattern next to XX. Keep XX and its cacophony known-answer test for the
  primitives, but no production caller uses XX any more.
- `CupriNet.Conjunction`: drive the two-message pattern. The binding signs the 64-byte `h` under the v3 label.
- `CupriNet.Marks`: `conjunction` v3 is a Security bump next to v2. Both are Active. `ConjunctionPolicy` holds the bridge.
- Tests: fixed-seed known-answer vectors for the new handshake in `spec/test-vectors/`, plus all existing
  Conjunction tests.
- Spec: 02 §2.1 (add ML-KEM-1024, AES-256-GCM, SHA-512), 04 §4.2–4.3 (pattern, name, sizes, the v3 label), and
  05 §5.4.

## Phase 2 — post-quantum Seal (ML-DSA-87) and symmetric layer

One release: the Seal and the symmetric layer both re-issue state that users hold, so they go together.

This makes identities and signed documents unforgeable. It is the larger phase, because a Seal's public key is
embedded in documents, links and identities.

### Construction

**One identity covers both keys.** A Seal is an Ed25519 key *and* an ML-DSA-87 key, and the Sigil is the hash of
the two together. There is no separate classical identity and post-quantum identity. This points the network one
way: post-quantum is where everything ends up, so the identity is built for it from the start.

- **Seal** = Ed25519 key ‖ ML-DSA-87 key. Public key 32 + 2592 = **2624 B**. The private key is stored as two
  32-byte seeds.
- **Signature** = Ed25519 signature ‖ ML-DSA-87 signature, 64 + 4627 = **4691 B**. Each half signs the same
  `label ‖ 0x00 ‖ body` (02 §2.4); ML-DSA in pure mode with an empty context.
  - A verifier MUST check both halves. The signature then holds as long as either algorithm does, which also
    covers a flaw found in ML-DSA or its implementation.
- **Sigil = SHA-384(Ed25519 key ‖ ML-DSA-87 key), 48 bytes.**
  - `Sigil.Size` and everything sized from it change: routing keys, the Litany, relay routes, Shrine address
    blocks, the Consecration transcript, the target tag.
  - A Bech32 fingerprint becomes 89 characters (`cupri1` + 77 + 6), just inside BIP-173's 90.
  - The Ferryman handle stays a 16-byte truncation.
- **Every Sigil changes value.**

**What this means for older nodes.** A node from before Phase 2 computes a Sigil from an Ed25519 key alone and
cannot verify the new one. So the identity is not something two versions can speak side by side, the way the
handshake is: every node has to be on a build that understands the new Seal before it can pair with one that
uses it. Coexistence in Phase 2 is therefore limited to:

- the handshake, where v2 and v3 stay side by side as in Phase 1;
- the Watchword hardener, where both are allowed.

If the Ed25519 half is retired later, the Seal's layout changes again and so does every Sigil. Keeping it costs
96 bytes per key and signature pair, so it should simply stay.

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
- the `BouncyCastleSuite` verifier (exactly 32 / 64)

Fields with no cap today should get the same bound:

- `IntonationCodec`
- the Conjunction binding
- `Relationship`

**Intonation links and QR.** Embedding the key and signature adds about 7.2 kB, or about 9.6 kB of base64. A QR
code holds at most 2331 bytes at ECC M.

Proposed: a **short link** carrying the Sigil and beacons, with the signed Intonation fetched over the Conjunction
after connecting. The Conjunction already pins the Sigil (04 §4.3.4 step 6), so this loses no authenticity. A full
link stays available for copy and paste. This needs its own design.

**LAN presence.** The datagram would grow from about 130 B to about 7.3 kB, a fragmented broadcast. Proposed:
announce the Sigil and port only, and let the Conjunction authenticate.

**Overlay batch sizes.** These counts were sized for 32-byte keys:

- `MaxAugury` = 16 and `MaxLookupDecrees` = 16 → about 117 kB per response, above the 64 KiB DataChannel floor;
- `MaxRecordsPerExchange` = 32 → about 235 kB;
- `Pageant` roster = 8;
- `Constellation` = 2000 records → about 15 MB in memory.

Re-derive each count from a byte budget (design/transports-and-limits.md).

**Cover traffic.** Effigy decoys are at most 512 B, but an authored Epistle would be about 7.3 kB. Raise the decoy
size distribution to match, and update the note in `Conduit.cs:86-92`.

**Courier** ([spec 12](../spec/12-courier.md)). It runs the Conjunction in three places (coordinator, client,
direct peer session), so it has the v3 handshake already. Phase 2 has to change:

- fixed Ed25519 sizes in the wire format:
  - the reservation key (32) and signature (64);
  - the link signature (64);
  - the invitation's peer key (32);
- the 32,768-character link cap: an invitation nests a signed broker link, and with the new Seal the two
  signatures and keys alone exceed it. Invitations need the same short-link treatment as Intonations;
- the handle, Tribute subject and DTLS binding, which hash with SHA-256.

The DTLS fingerprint the direct session binds is the browser's own and stays SHA-256. That is acceptable: the
binding only ties the session to one DTLS connection, and the session's secrecy comes from the Conjunction.

**Versions.** Every signed document moves to a new ordinal, and its label moves with it. PeerRecord, AscensionLink
and the rite author envelope gain a version field. The binding becomes format 3 with an ML-DSA key.

### Identity continuity

A post-quantum Seal is a new key, so it has a new Sigil. An Ed25519 signature cannot vouch for it: under the stated
assumption that signature is forgeable, so a "migration link" signed by the old key proves nothing. **The
post-quantum identity is therefore established afresh**:

- contacts are exchanged again through new links;
- Shrines publish a new address;
- channel owners issue new ownership chains;
- Ferryman reservations are made again.

There is no classical identity to fall back to: the one Seal covers both keys (see *Construction*).

### Symmetric layer

This part of Phase 2 is for CNSA conformance, not because the current primitives are weak.

- **Consecration v3, Veil and rites:** HKDF-SHA-384 and AES-256-GCM. The Veil's random 96-bit nonces are within
  GCM's 2³² messages-per-key bound, because a Veil key lives for one rite and direction in one Consecration.
- **Watchword hardener:** see below.
- **At rest:** `AeadDataProtector` moves to AES-256-GCM. A stored blob carries no algorithm tag today, so add a
  one-byte format prefix and re-encrypt existing stores on first open.
- **Toll** cookie: HMAC-SHA-384, truncated as today. Tribute, routing-key and ARQ hashes move to SHA-384 with
  Phase 2's width change.

### Watchword hardener: both allowed, chosen per channel — implemented

CNSA 2.0 approves PBKDF2, not Argon2id. PBKDF2 is far cheaper to attack with GPUs, which makes offline Watchword
guessing easier. Both are allowed until one is chosen.

**The choice cannot be negotiated per connection.** The hardener's output is the root of the channel's keys,
including its Ascendant: the overlay location and the ChannelId. Two members who harden the same Watchword
differently derive different channels and never find each other. The hardener is therefore a property of the
**channel**:

- it is chosen by its creator, like the Watchword's strength;
- it is carried inside the Watchword;
- it is checked by CupriMark's **accepted** pattern (05 §5.2), the way a document's version is.

CupriMark component `watchword`:

| Ordinal | Bump | Hardener | Text form |
|---|---|---|---|
| 1 | Functionality | Argon2id, m = 64 MiB, t = 3, p = 1 (unchanged) | `Appellation#Obscuration` (today's form) |
| 2 | Functionality | PBKDF2-HMAC-SHA-512, 600,000 iterations | `Appellation#2.Obscuration` |

- `.` is not a base64url character, so the tagged form is unambiguous, and existing Watchword strings keep their
  meaning.
- Both ordinals are Functionality bumps, so the floor stays at 0, and a node accepts `[1, 2]`.
- A new channel still defaults to ordinal 1 (Argon2id): a node from before the mark cannot read a marked
  Watchword, so the default moves to ordinal 2 only with the rest of Phase 2. That release also moves the HKDF
  that follows the hardener to SHA-384, so every channel's Ascendant moves then either way.
- **Once one hardener is chosen**, bury the other:
  - If PBKDF2 wins, bury ordinal 1.
  - If Argon2id wins, it needs a new ordinal 3: Burying is cumulative (`buried_floor` = highest Buried + 1), so
    burying 2 would also bury 1.
  - Either way, channels on the buried hardener must be re-created.

## Open decisions

1. **Browser AES-GCM:** an async AEAD seam over WebCrypto, or a constant-time managed AES-GCM. Either way it lives
   in the browser suite, so it does not block Phase 1 on native nodes.
2. **Which hardener wins** (above).
