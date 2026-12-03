namespace CupriNet.Alembic;

/// <summary>
/// The Alembic: the single seam through which all cryptography flows. Callers depend only on this
/// facade, never on a concrete provider — so the insecure Simulacrum used during early development
/// can be swapped for the BouncyCastle-backed secure suite (the Tempering) without touching callers.
/// </summary>
public interface ICryptoSuite
{
    /// <summary>Human-readable suite name (e.g. "Simulacrum", "BouncyCastle").</summary>
    string Name { get; }

    /// <summary>
    /// <c>false</c> for development-only suites that provide no real protection. Production hosts
    /// must refuse to start on an insecure suite unless insecure operation is explicitly consented to.
    /// </summary>
    bool IsSecure { get; }

    /// <summary>AES-256-GCM: the cipher of the transport, the Veil and data at rest.</summary>
    IAead Aead { get; }

    /// <summary>
    /// ChaCha20-Poly1305, the cipher before <see cref="Aead"/> was AES-256-GCM. Nothing is sealed with it any more;
    /// it opens data stored by an earlier build and runs the published Noise test vectors.
    /// </summary>
    IAead ChaCha20Poly1305 { get; }

    IHashProvider Hash { get; }
    /// <summary>HKDF-SHA-384: the key derivation of everything above the transport handshake.</summary>
    IKdf Kdf { get; }

    /// <summary>HKDF-SHA-512, used by the transport handshake.</summary>
    IKdf Kdf512 { get; }

    /// <summary>HKDF-SHA-256, as <see cref="Kdf"/> used to be. Kept for the published Noise test vectors only.</summary>
    IKdf Kdf256 { get; }

    IPasswordHardener Passwords { get; }

    /// <summary>
    /// PBKDF2-HMAC-SHA-512, the hardener a channel may choose in place of <see cref="Passwords"/> (Argon2id). It is
    /// far cheaper to attack with dedicated hardware; it is here because some deployments may only use it.
    /// </summary>
    IPasswordHardener Pbkdf2 { get; }
    IVerifier Verifier { get; }

    /// <summary>Diffie–Hellman key agreement (X25519). May be unsupported in insecure development suites.</summary>
    IKeyAgreement Agreement { get; }

    /// <summary>Key encapsulation (ML-KEM-1024). May be unsupported in insecure development suites.</summary>
    IKem Kem { get; }

    /// <summary>Creates a signer bound to the given private Seal.</summary>
    ISigner CreateSigner(ReadOnlySpan<byte> privateSeal);

    /// <summary>Generates a fresh long-term identity (Seal) key pair.</summary>
    SealKeyPair GenerateSeal();

    /// <summary>
    /// The Seal's scheme: an Ed25519 key and an ML-DSA-87 key held as one, signing with both. A signature verifies
    /// only if both halves do, so it holds as long as either algorithm does. <see cref="CreateSigner"/>,
    /// <see cref="GenerateSeal"/> and <see cref="Verifier"/> are this scheme; it is here for its sizes.
    /// </summary>
    ISealScheme CompositeSeal { get; }
}
