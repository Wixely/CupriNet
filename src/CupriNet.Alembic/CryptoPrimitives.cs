namespace CupriNet.Alembic;

/// <summary>An authenticated-encryption primitive (AEAD), e.g. ChaCha20-Poly1305.</summary>
public interface IAead
{
    int KeySize { get; }
    int NonceSize { get; }
    int TagSize { get; }

    /// <summary>Encrypts <paramref name="plaintext"/> and returns ciphertext concatenated with the tag.</summary>
    byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData);

    /// <summary>Decrypts and authenticates. Returns plaintext, or <c>null</c> if authentication fails.</summary>
    byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertextAndTag, ReadOnlySpan<byte> associatedData);
}

/// <summary>Cryptographic hashes (SHA-2 family).</summary>
public interface IHashProvider
{
    byte[] Sha256(ReadOnlySpan<byte> data);
    byte[] Sha384(ReadOnlySpan<byte> data);
    byte[] Sha512(ReadOnlySpan<byte> data);
}

/// <summary>A key-derivation function (HKDF).</summary>
public interface IKdf
{
    byte[] DeriveKey(ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length);
}

/// <summary>A memory-hard password hardener (Argon2id in the secure suite; the Crucible).</summary>
public interface IPasswordHardener
{
    byte[] Harden(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int length);
}

/// <summary>Produces detached signatures over a message using a private Seal.</summary>
public interface ISigner
{
    ReadOnlyMemory<byte> PublicKey { get; }
    byte[] Sign(ReadOnlySpan<byte> message);
}

/// <summary>Verifies detached signatures against a public Seal.</summary>
public interface IVerifier
{
    bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey);
}

/// <summary>A long-term identity (Seal) key pair.</summary>
public readonly record struct SealKeyPair(byte[] PrivateKey, byte[] PublicKey);

/// <summary>
/// Diffie–Hellman key agreement (X25519), used by the Noise transport handshake. Insecure development
/// suites may not support this (Noise requires real DH); calls then throw <see cref="NotSupportedException"/>.
/// </summary>
public interface IKeyAgreement
{
    /// <summary>Public-key length in bytes (32 for X25519).</summary>
    int PublicKeySize { get; }

    /// <summary>Generates a fresh agreement key pair.</summary>
    (byte[] PrivateKey, byte[] PublicKey) Generate();

    /// <summary>Derives the public key for a private key.</summary>
    byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey);

    /// <summary>Computes the shared secret between our private key and a peer's public key.</summary>
    byte[] Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey);
}

/// <summary>
/// A key-encapsulation mechanism (ML-KEM-1024, FIPS 203), used by the transport handshake. One side generates a
/// key pair and sends the encapsulation key; the other encapsulates to it and sends back the ciphertext; both then
/// hold the same shared secret. Insecure development suites do not support this; calls then throw
/// <see cref="NotSupportedException"/>.
/// </summary>
public interface IKem
{
    /// <summary>Encapsulation (public) key length in bytes (1568 for ML-KEM-1024).</summary>
    int EncapsulationKeySize { get; }

    /// <summary>Ciphertext length in bytes (1568 for ML-KEM-1024).</summary>
    int CiphertextSize { get; }

    /// <summary>Shared-secret length in bytes (32).</summary>
    int SharedSecretSize { get; }

    /// <summary>Generates a fresh key pair. The decapsulation key is the private half.</summary>
    (byte[] DecapsulationKey, byte[] EncapsulationKey) Generate();

    /// <summary>Derives the encapsulation key for a decapsulation key.</summary>
    byte[] DeriveEncapsulationKey(ReadOnlySpan<byte> decapsulationKey);

    /// <summary>
    /// Encapsulates a fresh shared secret to a peer's encapsulation key. Throws <see cref="ArgumentException"/>
    /// when the key is the wrong length or is not a valid encoding.
    /// </summary>
    (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> encapsulationKey);

    /// <summary>
    /// Recovers the shared secret from a ciphertext. A ciphertext of the right length never fails: one that was
    /// tampered with yields an unrelated secret, so the mismatch shows up as a failed AEAD, not here. Throws
    /// <see cref="ArgumentException"/> when the ciphertext is the wrong length.
    /// </summary>
    byte[] Decapsulate(ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext);
}

/// <summary>
/// A signature scheme a Seal can be made under: its sizes, key generation, signing and verification. A suite's
/// <see cref="ICryptoSuite.CreateSigner"/>, <see cref="ICryptoSuite.GenerateSeal"/> and
/// <see cref="ICryptoSuite.Verifier"/> are the scheme in use today; <see cref="ICryptoSuite.CompositeSeal"/> is the
/// one that follows it.
/// </summary>
public interface ISealScheme
{
    string Name { get; }

    /// <summary>Private key length in bytes, as stored.</summary>
    int PrivateKeySize { get; }

    int PublicKeySize { get; }

    int SignatureSize { get; }

    SealKeyPair Generate();

    /// <summary>Derives the public key for a private key.</summary>
    byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey);

    ISigner CreateSigner(ReadOnlySpan<byte> privateKey);

    /// <summary>Verifies a detached signature. A key or signature of the wrong length never verifies.</summary>
    bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey);
}
