using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using BcChaCha20Poly1305 = Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305;
using BcX25519Agreement = Org.BouncyCastle.Crypto.Agreement.X25519Agreement;

namespace CupriNet.Alembic.BouncyCastle;

/// <summary>
/// The secure crypto suite: a 100% managed, MIT-compatible implementation over BouncyCastle. This is
/// what replaces the Simulacrum at the Tempering (Phase 1b). It provides real Ed25519 signatures,
/// ChaCha20-Poly1305 authenticated encryption, and Argon2id password hardening; hashing and HKDF reuse
/// the BCL primitives from CupriNet.Alembic. For the transport handshake it provides ML-KEM-1024 key
/// encapsulation and AES-256-GCM. Wire shapes (32-byte keys, 12-byte nonce, 16-byte tag,
/// 64-byte signature) match the Simulacrum, so swapping suites changes no frame layouts.
/// </summary>
public sealed class BouncyCastleSuite : ICryptoSuite
{
    private readonly BclHashProvider _hash = new();
    private readonly BclHkdf _kdf = new();
    private readonly BclHkdf _kdf512 = new(HashAlgorithmName.SHA512);
    private readonly BclHkdf _kdf384 = new(HashAlgorithmName.SHA384);

    public string Name => "BouncyCastle";

    public bool IsSecure => true;

    public IAead Aead { get; } = new ChaCha20Poly1305Aead();

    public IAead AesGcm { get; } = new Aes256GcmAead();

    public IHashProvider Hash => _hash;

    public IKdf Kdf => _kdf;

    public IKdf Kdf512 => _kdf512;

    public IKdf Kdf384 => _kdf384;

    public IPasswordHardener Passwords { get; } = new Argon2idHardener();

    public IPasswordHardener Pbkdf2 { get; } = new Pbkdf2Hardener();

    public ISealScheme CompositeSeal { get; } = new Ed25519MLDsa87Seal();

    public IVerifier Verifier { get; } = new Ed25519Verifier();

    public IKeyAgreement Agreement { get; } = new X25519KeyAgreement();

    public IKem Kem { get; } = new MLKem1024();

    public ISigner CreateSigner(ReadOnlySpan<byte> privateSeal)
    {
        if (privateSeal.Length != Ed25519.SecretKeySize)
            throw new ArgumentException($"Private Seal must be {Ed25519.SecretKeySize} bytes.", nameof(privateSeal));
        return new Ed25519SignerImpl(privateSeal.ToArray());
    }

    public SealKeyPair GenerateSeal()
    {
        var privateKey = RandomNumberGenerator.GetBytes(Ed25519.SecretKeySize);
        var publicKey = new byte[Ed25519.PublicKeySize];
        Ed25519.GeneratePublicKey(privateKey, 0, publicKey, 0);
        return new SealKeyPair(privateKey, publicKey);
    }

    /// <summary>
    /// Ed25519 and ML-DSA-87 (FIPS 204) as one Seal. Keys and signatures are the two halves end to end, Ed25519
    /// first. Both halves sign the same message, ML-DSA in pure mode with an empty context, hedged.
    /// </summary>
    private sealed class Ed25519MLDsa87Seal : ISealScheme
    {
        private static readonly MLDsaParameters MLDsa = MLDsaParameters.ml_dsa_87;

        private const int SeedSize = 32;
        private const int MLDsaPublicKeySize = 2592;
        private const int MLDsaSignatureSize = 4627;

        public string Name => "Ed25519+ML-DSA-87";

        /// <summary>The Ed25519 seed, then the ML-DSA seed (FIPS 204 ξ).</summary>
        public int PrivateKeySize => SeedSize + SeedSize;

        public int PublicKeySize => Ed25519.PublicKeySize + MLDsaPublicKeySize;

        public int SignatureSize => Ed25519.SignatureSize + MLDsaSignatureSize;

        public SealKeyPair Generate()
        {
            var privateKey = RandomNumberGenerator.GetBytes(PrivateKeySize);
            return new SealKeyPair(privateKey, DerivePublicKey(privateKey));
        }

        public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey) => new Signer(this, privateKey).PublicKey.ToArray();

        public ISigner CreateSigner(ReadOnlySpan<byte> privateKey) => new Signer(this, privateKey);

        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
        {
            if (signature.Length != SignatureSize || publicKey.Length != PublicKeySize)
                return false;

            var m = message.ToArray();
            var classical = Ed25519.Verify(
                signature[..Ed25519.SignatureSize].ToArray(), 0, publicKey[..Ed25519.PublicKeySize].ToArray(), 0, m, 0, m.Length);

            bool postQuantum;
            try
            {
                var verifier = new MLDsaSigner(MLDsa, deterministic: false);
                verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsa, publicKey[Ed25519.PublicKeySize..].ToArray()));
                verifier.BlockUpdate(m, 0, m.Length);
                postQuantum = verifier.VerifySignature(signature[Ed25519.SignatureSize..].ToArray());
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or CryptoException)
            {
                postQuantum = false; // a key that does not decode is a key that does not verify
            }

            // Both, always: one half alone is exactly what this Seal exists not to depend on.
            return classical & postQuantum;
        }

        private sealed class Signer : ISigner
        {
            private readonly byte[] _classical;
            private readonly MLDsaPrivateKeyParameters _postQuantum;

            public Signer(Ed25519MLDsa87Seal scheme, ReadOnlySpan<byte> privateKey)
            {
                if (privateKey.Length != scheme.PrivateKeySize)
                    throw new ArgumentException($"Private Seal must be {scheme.PrivateKeySize} bytes.", nameof(privateKey));
                _classical = privateKey[..SeedSize].ToArray();
                _postQuantum = MLDsaPrivateKeyParameters.FromSeed(MLDsa, privateKey[SeedSize..].ToArray());

                var publicKey = new byte[scheme.PublicKeySize];
                Ed25519.GeneratePublicKey(_classical, 0, publicKey, 0);
                _postQuantum.GetPublicKeyEncoded().CopyTo(publicKey, Ed25519.PublicKeySize);
                PublicKey = publicKey;
            }

            public ReadOnlyMemory<byte> PublicKey { get; }

            public byte[] Sign(ReadOnlySpan<byte> message)
            {
                var m = message.ToArray();
                var signature = new byte[Ed25519.SignatureSize + MLDsaSignatureSize];
                Ed25519.Sign(_classical, 0, m, 0, m.Length, signature, 0);

                var signer = new MLDsaSigner(MLDsa, deterministic: false);
                signer.Init(true, new ParametersWithRandom(_postQuantum, CryptoServicesRegistrar.GetSecureRandom()));
                signer.BlockUpdate(m, 0, m.Length);
                var postQuantum = signer.GenerateSignature();
                if (postQuantum.Length != MLDsaSignatureSize)
                    throw new CryptoException("ML-DSA-87 produced a signature of an unexpected length.");
                postQuantum.CopyTo(signature, Ed25519.SignatureSize);
                return signature;
            }
        }
    }

    private sealed class Ed25519SignerImpl : ISigner
    {
        private readonly byte[] _privateKey;

        public Ed25519SignerImpl(byte[] privateKey)
        {
            _privateKey = privateKey;
            var publicKey = new byte[Ed25519.PublicKeySize];
            Ed25519.GeneratePublicKey(privateKey, 0, publicKey, 0);
            PublicKey = publicKey;
        }

        public ReadOnlyMemory<byte> PublicKey { get; }

        public byte[] Sign(ReadOnlySpan<byte> message)
        {
            var m = message.ToArray();
            var signature = new byte[Ed25519.SignatureSize];
            Ed25519.Sign(_privateKey, 0, m, 0, m.Length, signature, 0);
            return signature;
        }
    }

    private sealed class Ed25519Verifier : IVerifier
    {
        public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
        {
            if (signature.Length != Ed25519.SignatureSize || publicKey.Length != Ed25519.PublicKeySize)
                return false;
            var m = message.ToArray();
            return Ed25519.Verify(signature.ToArray(), 0, publicKey.ToArray(), 0, m, 0, m.Length);
        }
    }

    private sealed class ChaCha20Poly1305Aead : IAead
    {
        public int KeySize => 32;
        public int NonceSize => 12;
        public int TagSize => 16;

        public byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
            => AeadRun.Seal(new BcChaCha20Poly1305(), new ParametersWithIV(new KeyParameter(key.ToArray()), nonce.ToArray()), plaintext, associatedData);

        public byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertextAndTag, ReadOnlySpan<byte> associatedData)
            => ciphertextAndTag.Length < TagSize
                ? null
                : AeadRun.Open(new BcChaCha20Poly1305(), new ParametersWithIV(new KeyParameter(key.ToArray()), nonce.ToArray()), ciphertextAndTag, associatedData);
    }

    private sealed class Aes256GcmAead : IAead
    {
        public int KeySize => 32;
        public int NonceSize => 12;
        public int TagSize => 16;

        public byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
            => AeadRun.Seal(new GcmBlockCipher(AesUtilities.CreateEngine()), Parameters(key, nonce), plaintext, associatedData);

        public byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertextAndTag, ReadOnlySpan<byte> associatedData)
            => ciphertextAndTag.Length < TagSize
                ? null
                : AeadRun.Open(new GcmBlockCipher(AesUtilities.CreateEngine()), Parameters(key, nonce), ciphertextAndTag, associatedData);

        private AeadParameters Parameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
        {
            // AES-256 only, and a 96-bit nonce only: GCM accepts other sizes, and each is a different, weaker mode.
            if (key.Length != KeySize)
                throw new ArgumentException($"AES-256-GCM key must be {KeySize} bytes.", nameof(key));
            if (nonce.Length != NonceSize)
                throw new ArgumentException($"AES-256-GCM nonce must be {NonceSize} bytes.", nameof(nonce));
            return new AeadParameters(new KeyParameter(key.ToArray()), TagSize * 8, nonce.ToArray());
        }
    }

    /// <summary>Drives a BouncyCastle AEAD cipher: output is ciphertext followed by the tag.</summary>
    private static class AeadRun
    {
        public static byte[] Seal(IAeadCipher cipher, ICipherParameters parameters, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
        {
            cipher.Init(true, parameters);
            return Process(cipher, plaintext, associatedData);
        }

        public static byte[]? Open(IAeadCipher cipher, ICipherParameters parameters, ReadOnlySpan<byte> ciphertextAndTag, ReadOnlySpan<byte> associatedData)
        {
            cipher.Init(false, parameters);
            try
            {
                return Process(cipher, ciphertextAndTag, associatedData);
            }
            catch (InvalidCipherTextException)
            {
                return null;
            }
        }

        private static byte[] Process(IAeadCipher cipher, ReadOnlySpan<byte> data, ReadOnlySpan<byte> associatedData)
        {
            if (!associatedData.IsEmpty)
            {
                var aad = associatedData.ToArray();
                cipher.ProcessAadBytes(aad, 0, aad.Length);
            }

            var input = data.ToArray();
            var output = new byte[cipher.GetOutputSize(input.Length)];
            var written = cipher.ProcessBytes(input, 0, input.Length, output, 0);
            written += cipher.DoFinal(output, written);
            if (written == output.Length)
                return output;
            var result = new byte[written];
            Array.Copy(output, result, written);
            return result;
        }
    }

    private sealed class MLKem1024 : IKem
    {
        private static readonly MLKemParameters Parameters = MLKemParameters.ml_kem_1024;

        /// <summary>The decapsulation key is kept as its seed (FIPS 203 d ‖ z), not the expanded form.</summary>
        private const int SeedSize = 64;

        public int EncapsulationKeySize => 1568;
        public int CiphertextSize => 1568;
        public int SharedSecretSize => 32;

        public (byte[] DecapsulationKey, byte[] EncapsulationKey) Generate()
        {
            var seed = RandomNumberGenerator.GetBytes(SeedSize);
            return (seed, DeriveEncapsulationKey(seed));
        }

        public byte[] DeriveEncapsulationKey(ReadOnlySpan<byte> decapsulationKey)
            => PrivateKey(decapsulationKey).GetPublicKeyEncoded();

        public (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> encapsulationKey)
        {
            if (encapsulationKey.Length != EncapsulationKeySize)
                throw new ArgumentException($"ML-KEM-1024 encapsulation key must be {EncapsulationKeySize} bytes.", nameof(encapsulationKey));

            MLKemPublicKeyParameters publicKey;
            try
            {
                // Runs the FIPS 203 §7.2 input check: every coefficient must be reduced.
                publicKey = MLKemPublicKeyParameters.FromEncoding(Parameters, encapsulationKey.ToArray());
            }
            catch (Exception e) when (e is not ArgumentException)
            {
                throw new ArgumentException("Not a valid ML-KEM-1024 encapsulation key.", nameof(encapsulationKey), e);
            }

            var encapsulator = new MLKemEncapsulator(Parameters);
            encapsulator.Init(new ParametersWithRandom(publicKey, CryptoServicesRegistrar.GetSecureRandom()));
            var ciphertext = new byte[encapsulator.EncapsulationLength];
            var secret = new byte[encapsulator.SecretLength];
            encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
            return (ciphertext, secret);
        }

        public byte[] Decapsulate(ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext)
        {
            if (ciphertext.Length != CiphertextSize)
                throw new ArgumentException($"ML-KEM-1024 ciphertext must be {CiphertextSize} bytes.", nameof(ciphertext));

            var decapsulator = new MLKemDecapsulator(Parameters);
            decapsulator.Init(PrivateKey(decapsulationKey));
            var secret = new byte[decapsulator.SecretLength];
            var input = ciphertext.ToArray();
            decapsulator.Decapsulate(input, 0, input.Length, secret, 0, secret.Length);
            return secret;
        }

        private static MLKemPrivateKeyParameters PrivateKey(ReadOnlySpan<byte> decapsulationKey)
        {
            if (decapsulationKey.Length != SeedSize)
                throw new ArgumentException($"ML-KEM-1024 decapsulation key must be a {SeedSize}-byte seed.", nameof(decapsulationKey));
            return MLKemPrivateKeyParameters.FromSeed(Parameters, decapsulationKey.ToArray());
        }
    }

    private sealed class X25519KeyAgreement : IKeyAgreement
    {
        public int PublicKeySize => 32;

        public (byte[] PrivateKey, byte[] PublicKey) Generate()
        {
            var privateKey = new X25519PrivateKeyParameters(RandomNumberGenerator.GetBytes(32), 0);
            return (privateKey.GetEncoded(), privateKey.GeneratePublicKey().GetEncoded());
        }

        public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
            => new X25519PrivateKeyParameters(privateKey.ToArray(), 0).GeneratePublicKey().GetEncoded();

        public byte[] Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey)
        {
            var agreement = new BcX25519Agreement();
            agreement.Init(new X25519PrivateKeyParameters(privateKey.ToArray(), 0));
            var secret = new byte[agreement.AgreementSize];
            agreement.CalculateAgreement(new X25519PublicKeyParameters(peerPublicKey.ToArray(), 0), secret, 0);
            return secret;
        }
    }

    private sealed class Argon2idHardener : IPasswordHardener
    {
        // RFC 9106-style parameters: memory-hard. Tunable per device profile later.
        private const int MemoryKb = 65536; // 64 MiB
        private const int Iterations = 3;
        private const int Parallelism = 1;

        public byte[] Harden(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int length)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

            var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithMemoryAsKB(MemoryKb)
                .WithIterations(Iterations)
                .WithParallelism(Parallelism)
                .WithSalt(salt.ToArray())
                .Build();

            var generator = new Argon2BytesGenerator();
            generator.Init(parameters);

            var output = new byte[length];
            generator.GenerateBytes(password.ToArray(), output, 0, length);
            return output;
        }
    }
}
