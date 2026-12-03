using System.Security.Cryptography;
using System.Text.Json;
using CupriNet.Alembic;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The composite Seal (Ed25519 and ML-DSA-87 as one key), and the hash, KDF and hardener that arrive with it. The
/// ML-DSA known answers are NIST's ACVP vectors, held in Vectors/ml-dsa-87.json.
/// </summary>
public class CompositeSealTests
{
    private static readonly MLDsaParameters MLDsa = MLDsaParameters.ml_dsa_87;
    private static readonly JsonElement Vectors = JsonDocument.Parse(File.ReadAllText(
        Path.Combine(RepositoryRoot(), "tests", "CupriNet.UnitTests", "Vectors", "ml-dsa-87.json"))).RootElement;

    [Fact]
    public void Sizes_AreEd25519PlusMlDsa87()
    {
        var seal = CryptoSuites.Secure().CompositeSeal;
        Assert.Equal(32 + 32, seal.PrivateKeySize);
        Assert.Equal(32 + 2592, seal.PublicKeySize);
        Assert.Equal(64 + 4627, seal.SignatureSize);

        var pair = seal.Generate();
        Assert.Equal(seal.PrivateKeySize, pair.PrivateKey.Length);
        Assert.Equal(seal.PublicKeySize, pair.PublicKey.Length);
        Assert.Equal(pair.PublicKey, seal.DerivePublicKey(pair.PrivateKey));
        Assert.Equal(pair.PublicKey, seal.CreateSigner(pair.PrivateKey).PublicKey.ToArray());
    }

    [Fact]
    public void MlDsaKeyGeneration_MatchesNistVector()
    {
        var vector = Vectors.GetProperty("keyGen");
        var seed = Hex(vector, "seed");
        var expected = Hex(vector, "pk");

        // The library's key generation is FIPS 204's.
        Assert.Equal(expected, MLDsaPrivateKeyParameters.FromSeed(MLDsa, seed).GetPublicKeyEncoded());

        // And the Seal's ML-DSA half is exactly that key, from the second 32 bytes of the private Seal.
        var seal = CryptoSuites.Secure().CompositeSeal;
        var publicKey = seal.DerivePublicKey([.. new byte[32], .. seed]);
        Assert.Equal(expected, publicKey[32..]);
    }

    [Fact]
    public void MlDsaSigning_MatchesNistVector()
    {
        var vector = Vectors.GetProperty("sigGen");
        var signer = new MLDsaSigner(MLDsa, deterministic: true);
        signer.Init(true, new ParametersWithContext(MLDsaPrivateKeyParameters.FromEncoding(MLDsa, Hex(vector, "sk")), Hex(vector, "context")));
        var message = Hex(vector, "message");
        signer.BlockUpdate(message, 0, message.Length);
        Assert.Equal(Hex(vector, "signature"), signer.GenerateSignature());
    }

    [Fact]
    public void MlDsaVerification_MatchesNistVectors()
    {
        var seen = new HashSet<bool>();
        foreach (var vector in Vectors.GetProperty("sigVer").EnumerateArray())
        {
            var verifier = new MLDsaSigner(MLDsa, deterministic: false);
            verifier.Init(false, new ParametersWithContext(MLDsaPublicKeyParameters.FromEncoding(MLDsa, Hex(vector, "pk")), Hex(vector, "context")));
            var message = Hex(vector, "message");
            verifier.BlockUpdate(message, 0, message.Length);
            var expected = vector.GetProperty("testPassed").GetBoolean();
            Assert.Equal(expected, verifier.VerifySignature(Hex(vector, "signature")));
            seen.Add(expected);
        }

        Assert.Equal(2, seen.Count); // the vectors include one that verifies and ones that must not
    }

    [Fact]
    public void Signature_VerifiesAndIsHedged()
    {
        var seal = CryptoSuites.Secure().CompositeSeal;
        var pair = seal.Generate();
        var signer = seal.CreateSigner(pair.PrivateKey);
        var message = "cuprinet/test/v1\0body"u8.ToArray();

        var first = signer.Sign(message);
        var second = signer.Sign(message);
        Assert.Equal(seal.SignatureSize, first.Length);
        Assert.True(seal.Verify(message, first, pair.PublicKey));
        Assert.True(seal.Verify(message, second, pair.PublicKey));

        // Ed25519 is deterministic; the ML-DSA half takes fresh randomness each time.
        Assert.Equal(first[..64], second[..64]);
        Assert.NotEqual(first[64..], second[64..]);
    }

    [Fact]
    public void EachHalf_IsAnOrdinarySignatureOverTheSameMessage()
    {
        var suite = CryptoSuites.Secure();
        var seal = suite.CompositeSeal;
        var pair = seal.Generate();
        var message = RandomNumberGenerator.GetBytes(200);
        var signature = seal.CreateSigner(pair.PrivateKey).Sign(message);

        // The first 64 bytes verify as plain Ed25519 under the first 32 bytes of the key.
        Assert.True(Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.Verify(signature, 0, pair.PublicKey, 0, message, 0, message.Length));

        // The rest verifies as pure ML-DSA-87 with an empty context under the rest of the key.
        var verifier = new MLDsaSigner(MLDsa, deterministic: false);
        verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsa, pair.PublicKey[32..]));
        verifier.BlockUpdate(message, 0, message.Length);
        Assert.True(verifier.VerifySignature(signature[64..]));
    }

    [Theory]
    [InlineData(0)]      // the Ed25519 half
    [InlineData(63)]
    [InlineData(64)]     // the ML-DSA half
    [InlineData(4690)]
    public void ASignatureWithEitherHalfDamaged_DoesNotVerify(int index)
    {
        var seal = CryptoSuites.Secure().CompositeSeal;
        var pair = seal.Generate();
        var message = "message"u8.ToArray();
        var signature = seal.CreateSigner(pair.PrivateKey).Sign(message);

        signature[index] ^= 0x01;
        Assert.False(seal.Verify(message, signature, pair.PublicKey));
    }

    [Fact]
    public void OneValidHalf_IsNotEnough()
    {
        var seal = CryptoSuites.Secure().CompositeSeal;
        var mine = seal.Generate();
        var theirs = seal.Generate();
        var message = "message"u8.ToArray();
        var signature = seal.CreateSigner(mine.PrivateKey).Sign(message);
        var forged = seal.CreateSigner(theirs.PrivateKey).Sign(message);

        // Someone who can forge Ed25519 alone: a valid Ed25519 half for a key of their choosing, and my ML-DSA half.
        byte[] mixedKey = [.. theirs.PublicKey[..32], .. mine.PublicKey[32..]];
        byte[] mixedSignature = [.. forged[..64], .. signature[64..]];
        Assert.True(seal.Verify(message, mixedSignature, mixedKey));        // a different key: a different identity
        Assert.False(seal.Verify(message, mixedSignature, mine.PublicKey)); // never mine

        // And the other way round.
        byte[] other = [.. signature[..64], .. forged[64..]];
        Assert.False(seal.Verify(message, other, mine.PublicKey));
    }

    [Fact]
    public void WrongMessageKeyOrLength_DoesNotVerify()
    {
        var seal = CryptoSuites.Secure().CompositeSeal;
        var pair = seal.Generate();
        var message = "message"u8.ToArray();
        var signature = seal.CreateSigner(pair.PrivateKey).Sign(message);

        Assert.False(seal.Verify("massage"u8, signature, pair.PublicKey));
        Assert.False(seal.Verify(message, signature, seal.Generate().PublicKey));
        Assert.False(seal.Verify(message, signature.AsSpan(1), pair.PublicKey));
        Assert.False(seal.Verify(message, signature, pair.PublicKey.AsSpan(1)));
        Assert.False(seal.Verify(message, signature.AsSpan(0, 64), pair.PublicKey.AsSpan(0, 32))); // an Ed25519-only pair
        Assert.False(seal.Verify(message, new byte[seal.SignatureSize], new byte[seal.PublicKeySize]));
        Assert.Throws<ArgumentException>(() => seal.CreateSigner(new byte[32]));
    }

    [Fact]
    public void Simulacrum_HasTheSameShapes()
    {
        var real = CryptoSuites.Secure().CompositeSeal;
        var hollow = CryptoSuites.Simulacrum().CompositeSeal;
        Assert.Equal(real.PrivateKeySize, hollow.PrivateKeySize);
        Assert.Equal(real.PublicKeySize, hollow.PublicKeySize);
        Assert.Equal(real.SignatureSize, hollow.SignatureSize);

        var pair = hollow.Generate();
        Assert.Equal(real.PublicKeySize, pair.PublicKey.Length);
        Assert.Equal(real.SignatureSize, hollow.CreateSigner(pair.PrivateKey).Sign("x"u8).Length);
    }

    [Fact]
    public async Task AStoredEd25519Identity_IsCarriedForwardAsTheClassicalHalf()
    {
        var suite = CryptoSuites.Secure();
        var store = new CupriNet.Persistence.InMemorySecretStore();

        // As an earlier build stored it: a 32-byte seed and a 32-byte public key.
        var seed = RandomNumberGenerator.GetBytes(32);
        await store.StoreAsync("identity/seal", CupriNet.Core.SealCodec.Encode(new SealKeyPair(seed, new byte[32])));

        var identities = new CupriNet.Core.IdentityStore(store);
        var upgraded = await identities.LoadOrCreateAsync(suite);

        Assert.Equal(64, upgraded.Seal.PrivateKey.Length);
        Assert.Equal(seed, upgraded.Seal.PrivateKey[..32]);
        Assert.Equal(suite.CompositeSeal.PublicKeySize, upgraded.Seal.PublicKey.Length);
        Assert.Equal(48, upgraded.Sigil.Span.Length);
        Assert.Equal(SHA384.HashData(upgraded.Seal.PublicKey), upgraded.Sigil.Span.ToArray());

        // It signs, and it is the same identity the next time the node starts.
        var signature = suite.CreateSigner(upgraded.Seal.PrivateKey).Sign("x"u8);
        Assert.True(suite.Verifier.Verify("x"u8, signature, upgraded.Seal.PublicKey));
        Assert.Equal(upgraded.Sigil, (await identities.LoadOrCreateAsync(suite)).Sigil);
    }

    // --- The hash, KDF and hardener ------------------------------------------------------------------------------

    [Fact]
    public void Sha384_MatchesTheFipsVector()
    {
        // FIPS 180-4, "abc".
        Assert.Equal(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            Convert.ToHexStringLower(CryptoSuites.Secure().Hash.Sha384("abc"u8)));
    }

    [Fact]
    public void HkdfSha384_AgreesWithThePlatformImplementation()
    {
        var ikm = RandomNumberGenerator.GetBytes(32);
        var salt = RandomNumberGenerator.GetBytes(48);
        var info = "info"u8.ToArray();
        var kdf = CryptoSuites.Secure().Kdf;

        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA384, ikm, 100, salt, info), kdf.DeriveKey(ikm, salt, info, 100));
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA384, ikm, 32, salt: null, info), kdf.DeriveKey(ikm, [], info, 32));
    }

    [Theory]
    [InlineData(1, "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce")]
    [InlineData(2, "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e")]
    public void Pbkdf2HmacSha512_MatchesKnownAnswers(int iterations, string expected)
    {
        Assert.Equal(expected, Convert.ToHexStringLower(new Pbkdf2Hardener(iterations).Harden("password"u8, "salt"u8, 64)));
    }

    [Fact]
    public void Pbkdf2_AtTheProtocolCount_IsDeterministicAndNotArgon2id()
    {
        var suite = CryptoSuites.Secure();
        var salt = RandomNumberGenerator.GetBytes(16);

        var derived = suite.Pbkdf2.Harden("channel"u8, salt, 32);
        Assert.Equal(derived, new Pbkdf2Hardener(Pbkdf2Hardener.ProtocolIterations).Harden("channel"u8, salt, 32));
        Assert.Equal(600_000, Pbkdf2Hardener.ProtocolIterations);
        Assert.NotEqual(derived, new Pbkdf2Hardener(599_999).Harden("channel"u8, salt, 32));
        Assert.NotEqual(derived, suite.Passwords.Harden("channel"u8, salt, 32));
    }

    private static byte[] Hex(JsonElement element, string property) => Convert.FromHexString(element.GetProperty(property).GetString()!);

    private static string RepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "CupriNet.slnx")))
                return directory.FullName;
        }

        throw new InvalidOperationException("Could not find the repository root from the test directory.");
    }
}
