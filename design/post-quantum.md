# CupriNet post-quantum cryptography — design

**CupriNet runs on a suite built from CNSA 2.0 algorithms, each public-key one paired with a classical one. Nothing
in it depends on either kind alone for confidentiality or authenticity. This note records what the suite is, why it is shaped the way
it is, and what moving to it cost.**

> Status: implemented. The wire formats are in [spec/](../spec/README.md): the primitives in
> [02](../spec/02-cryptography.md), the handshake in [04](../spec/04-conjunction.md), versions in
> [05](../spec/05-versioning.md).

## The suite

| Role | Algorithm | Before |
|---|---|---|
| Key establishment | **ML-KEM-1024** (FIPS 203) and X25519, both mixed into the keys | X25519 |
| Signature (the Seal) | **ML-DSA-87** (FIPS 204) and Ed25519, as one key | Ed25519 |
| AEAD | **AES-256-GCM** | ChaCha20-Poly1305 |
| Hash | **SHA-384**; SHA-512 inside the handshake | SHA-256 |
| MAC / KDF | **HMAC / HKDF-SHA-384**; HKDF-SHA-512 inside the handshake | HMAC / HKDF-SHA-256 |
| Password hardening | Argon2id, or **PBKDF2-HMAC-SHA-512** where a channel chooses it | Argon2id |

Library: `BouncyCastle.Cryptography`, managed, for ML-KEM, ML-DSA and AES-GCM. .NET's own `MLKem` / `MLDsa`
classes wrap the platform crypto library and do not exist in a browser, so the suite stays on BouncyCastle.

Three places still use something else, each because it is not ours to change:

- a WebRTC endpoint's DTLS certificate fingerprint is SHA-256, because the browser computes it;
- CupriMark's catalogue id and negotiation digest are SHA-256, inside the CupriMark library;
- Argon2id is not a CNSA algorithm. It stays the default hardener because PBKDF2 is far cheaper to attack; a
  channel that must use PBKDF2 can (see *Watchword hardener*).

## What was exposed

| Algorithm | Where it was | If broken |
|---|---|---|
| **X25519** | The Conjunction handshake only | **Confidentiality.** Recorded sessions could be decrypted after the fact. Forward secrecy did not help, because every key came from X25519. |
| **Ed25519** | Identity binding, every signed document, the rite author envelope, the admission claim, rendezvous keys, Shrine Signets | **Authenticity.** Anyone could forge any Seal: impersonate a peer or Shrine, forge links, channel ownership and overlay records. |

The symmetric primitives were not broken by that assumption. They changed because CNSA 2.0 names AES-256 and
SHA-384/512.

## Both, everywhere

Every public-key operation is done twice over, once with a post-quantum algorithm and once with a classical one,
and the result needs both:

- the handshake's session keys take the ML-KEM-1024 secret **and** the X25519 secret;
- a signature is valid only if its ML-DSA-87 half **and** its Ed25519 half verify.

A combined scheme is as strong as its stronger half. So this costs nothing if classical cryptography is broken,
and it is what stands if a flaw is found in ML-KEM, ML-DSA or their implementations, all of which are new. The
price is about 250 bytes per connection and under a millisecond of work a side. It is also why the suite cannot
be called CNSA 2.0 alone: X25519 and Ed25519 are not CNSA algorithms. They are additions to it, never substitutes.

## The handshake (Conjunction v4)

An ephemeral X25519 exchange and an ephemeral ML-KEM-1024 exchange together, in the shape of Noise's
hybrid-forward-secrecy extension:

```
Noise_NNhfs_25519+MLKEM1024_AESGCM_SHA512

  -> e, e1          initiator: a fresh X25519 key (32 B) and ML-KEM-1024 encapsulation key (1568 B)
  <- e, ee, ekem1   responder: its X25519 key (32 B), the DH of the two, and the sealed KEM ciphertext (1584 B)
```

- The handshake has no static keys and authenticates nobody. Each side then signs the handshake hash with its
  Seal. Someone in the middle holds two sessions with two different hashes, so a signature carried from one to
  the other fails. This is the same argument the old Noise_XX handshake rested on, without its per-connection
  "static" keys, which authenticated nothing.
- **Forward secrecy:** both key pairs are made per connection and discarded after use.
- An all-zero X25519 secret is refused. A low-order key would otherwise make the classical half contribute
  nothing while appearing to.
- **Tested against:** NIST's ACVP vectors for ML-KEM-1024; the cacophony vector for
  `Noise_XX_25519_AESGCM_SHA512`, which exercises the same hash, key truncation, nonce layout and split; and a
  generated vector for the handshake itself in `spec/test-vectors/04-conjunction.json`.

### What happened to the classical handshake

For one release (0.8.0) the Conjunction spoke two handshakes: v3 exchanged keys with ML-KEM-1024 alone and v2 was
Noise_XX over X25519 alone, with a CupriMark floor override to keep v2 acceptable. The first message carried both
offers, and two nodes that shared v3 always ran it. That is a different thing from v4, which is one handshake
using both algorithms at once.

That was removed with the new Seal. A node from before it cannot verify the new identity, whatever handshake is
offered, so a peer limited to Noise_XX has no way to pair. Keeping a second, classical-only handshake would have
kept a downgrade surface for nobody's benefit. v1 to v3 are Buried.

## The Seal

**One identity covers both keys.** A Seal is an Ed25519 key and an ML-DSA-87 key held as one. There is no
separate classical identity and post-quantum identity.

- **Public key** = Ed25519 key ‖ ML-DSA-87 key: 32 + 2592 = **2624 B**. The private key is stored as two
  32-byte seeds.
- **Signature** = Ed25519 signature ‖ ML-DSA-87 signature: 64 + 4627 = **4691 B**. Each half signs the same
  bytes; ML-DSA in pure mode with an empty context.
- A verifier checks both halves. The signature holds as long as either algorithm does, which also covers a flaw
  found in ML-DSA or in its implementation.
- **Sigil = SHA-384(public key), 48 bytes.** A Bech32 fingerprint is 89 characters.
- Tested against NIST's ACVP vectors for ML-DSA-87 key generation, signing and verification.

### Every identity is new

A node from before the composite Seal computes a Sigil from an Ed25519 key alone and cannot verify the new one. So
identities could not move side by side the way a handshake can: this was a flag day.

- A node that starts on the new build keeps its Ed25519 key as the classical half and makes an ML-DSA half beside
  it. Its Sigil is new all the same, because a Sigil is the hash of both keys.
- An Ed25519 signature could not vouch for the new key: under the assumption this work started from, that
  signature is forgeable. So there is no migration link. Contacts are exchanged again, Shrines have new
  addresses, channel owners issue new ownership chains.
- Contacts a node remembered under an Ed25519 key alone are dropped when it loads them.

## What the larger Seal changed

A key and signature together are now 7,315 bytes, where they were 96.

**Links and QR codes.** A signed link (an Intonation) is several kilobytes and no longer fits a QR code. There
is now a second, short link, the **Summons**: a network, a Sigil, up to four addresses and, where there is
one, the WebRTC endpoint a browser dials. It is not signed. Whoever follows it pins the Sigil in the
Conjunction, so only the holder of that Seal can answer. What it gives up against an Intonation is what a
signature vouches for: an expiry, referrals, relay routes. Lodestar's status page and the sample put a Summons
in their QR codes.

A Summons names a node or a Shrine, never both. One that names a Shrine carries the site's address where the
other carries the node's Sigil, so it is the same size, and following it is a visit pinned to that address. The
node hosting the site is not in it: a visit never shows the node, and a link carrying both would tie them
together for everyone who saw it.

What is hosted there is not CupriNet's to list. A Shrine is anything under a key of its own, a site or a chat
server or a game lobby, and a Summons has a free-text **service** field for the application's own name for it,
and tagged fields the application owns for anything else. There is no registry, as there is none for the raw
session rite. Everything after the addresses is a tagged field, the WebRTC endpoint among them, so a reader
skips what it does not know and the next addition needs no new version.

**LAN presence.** A signed announcement would be a seven-kilobyte broadcast. It is now a Sigil and a port,
unsigned, in one small datagram. A dial pins the Sigil, so a forged announcement can waste a dial and nothing
more, which a replayed signed one could do too.

**Overlay batches.** An overlay answer and a peer exchange carry 8 records, down from 16 and 32. The node's
table still holds 2000 records, which is now about 15 MB.

**Cover traffic.** A decoy frame carries the length of the key, signature and Veil overhead a real message
does. Without that a decoy would be told from a message by its size alone.

**Courier.** A reservation and both link types carry the new key and signature. An invitation holds its broker
link as bytes, not as a link inside a link, which keeps it under the 32,768-character cap. A direct session
reserves 8192 bytes of its message ceiling for the author envelope.

**Decoder limits** come from one definition, `SealLimits`.

## The symmetric layer

- **Consecration v3, the Veil and the channel key schedule** run on HKDF-SHA-384 and AES-256-GCM. v2 is Buried.
- **The Veil's nonces are still random.** AES-GCM with random 96-bit nonces is safe for 2³² messages under one
  key, so a Veil key refuses to seal past that. A Veil key lives for one rite and direction in one Consecration.
- **Data at rest** is AES-256-GCM, and a stored blob begins with a format byte. A blob from before that byte is
  ChaCha20-Poly1305; it still opens, and is written back in the new format when next saved.
- **AES is constant-time everywhere.** BouncyCastle's AES-GCM runs on the CPU's own instructions only on x86
  (AES-NI and PCLMULQDQ). Anywhere else, which is WebAssembly and every ARM processor, it falls back to lookup
  tables, and those leak a key through cache timing to other code on the same machine. So there the suite uses
  its own cipher, `ConstantTimeAes256Gcm`: bitsliced AES with the S-box as a circuit, and GHASH by integer
  multiplication, with no table and no branch on a key or on data. It leans on the machine multiplying two
  64-bit integers in constant time, which x86-64 and ARM64 do. Both ciphers produce the same bytes, so nothing
  is negotiated. Tested against the GCM specification's AES-256 vectors and against .NET's `AesGcm` at every
  length up to five batches of four blocks.
- **Hashes** are SHA-384. A value with a fixed field of 32 bytes or fewer keeps its size and takes the leading
  bytes: routing keys, handles, the Courier DTLS binding, Reliquary chunk hashes.

## Watchword hardener

CNSA 2.0 approves PBKDF2, not Argon2id. PBKDF2 is far cheaper to attack with GPUs, which makes offline Watchword
guessing easier. Both are allowed.

**The choice cannot be negotiated per connection.** The hardener's output is the root of the channel's keys,
including where the channel is found on the overlay. Two members who harden the same Watchword differently derive
different channels and never meet. So the hardener belongs to the **channel**: its creator chooses it, and the
Watchword carries it.

| CupriMark `watchword` ordinal | Hardener | Written as |
|---|---|---|
| 1 | Argon2id, m = 64 MiB, t = 3, p = 1 | `Appellation#Obscuration` |
| 2 | PBKDF2-HMAC-SHA-512, 600,000 iterations | `Appellation#2.Obscuration` |

- `.` is not a base64url character, so the marked form is unambiguous.
- Both ordinals are Functionality bumps, so neither is preferred by the catalogue.
- A new channel defaults to ordinal 1.
- Retiring one later means Burying its ordinal. Burying is cumulative, so retiring PBKDF2 and keeping Argon2id
  would need Argon2id re-issued as a new ordinal first.

## Transports and the browser

CupriNet does not trust its transports. The Conjunction runs end to end over every one of them: TCP, reliable
UDP, Tor and the WebRTC DataChannel. So the suite protects content and peer identity whatever the transport's own
crypto is.

| Layer | Its crypto | If classical is broken |
|---|---|---|
| **WebRTC DTLS** | ECDHE and certificate fingerprints | The DTLS layer is transparent to an attacker: SCTP framing and DataChannel labels show. Content and identities are still under the Conjunction. |
| **Tor** | ntor, Ed25519 onion addresses | Tor's anonymity is gone: recorded circuits can be unwrapped, and onion addresses impersonated. Impersonation fails at the Conjunction, which pins the Sigil. **Anonymity against a recording adversary cannot be promised over Tor** until Tor itself changes. |
| **The web page** that delivers a browser client | HTTPS: key exchange is hybrid ML-KEM in current browsers, but server certificates are classical | Passive recording of the page load is safe. **An active attacker who can forge a certificate can serve a modified client**, which defeats everything above it. CupriNet cannot fix this from inside the page. |

A browser does not need to support any post-quantum algorithm itself: a browser client runs CupriNet's own
managed code, which brings ML-KEM and ML-DSA with it.

## Open

1. **AES without the CPU's instructions is slow.** The constant-time cipher (see *The symmetric layer*) seals
   about 40 MB a second on a desktop CPU, a twentieth of what AES-NI does, and a short message costs about
   16 microseconds, most of it key setup. An ARM node could use the operating system's AES-GCM, which is
   hardware-backed and constant-time, where .NET offers it; a browser cannot, because WebCrypto is asynchronous
   and the cipher seam is not.
2. **Speed on a phone.** The suite runs in a browser: Nodestar's browser tests complete the handshake and verify
   the Seal in Chromium, and its WebAssembly probe times a visit's public-key work at a few milliseconds on a
   desktop CPU. Nothing has been measured on a phone.
3. **Which hardener stays**, if only one is to.
4. **The node's table** holds 2000 records at about 7 kB each. Whether that should shrink is undecided.
