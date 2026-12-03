using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using CupriNet.Alembic;
using CupriNet.Noise;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The transport handshake, Noise_NNhfs_25519+MLKEM1024_AESGCM_SHA512, and the primitives under it.
/// </summary>
public class NoiseKemTests
{
    private const int X25519Key = 32;
    private const int KemKey = 1568;    // an ML-KEM-1024 encapsulation key, and a ciphertext
    private const int Tag = 16;

    [Fact]
    public void Handshake_Completes_AndDerivesSharedTransport()
    {
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        // -> e, e1: an X25519 key and an ML-KEM-1024 encapsulation key
        var first = initiator.WriteMessage();
        Assert.Equal(X25519Key + KemKey, first.Length);
        Assert.Empty(responder.ReadMessage(first));

        // <- e, ee, ekem1: an X25519 key, the sealed KEM ciphertext, and the tag of the empty payload
        var second = responder.WriteMessage();
        Assert.Equal(X25519Key + KemKey + Tag + Tag, second.Length);
        Assert.Empty(initiator.ReadMessage(second));

        Assert.True(initiator.HandshakeComplete);
        Assert.True(responder.HandshakeComplete);

        var initiatorTransport = initiator.Split();
        var responderTransport = responder.Split();

        // Both sides agree on the handshake hash (channel binding), and it is a SHA-512.
        Assert.Equal(64, initiatorTransport.HandshakeHash.Length);
        Assert.Equal(initiatorTransport.HandshakeHash, responderTransport.HandshakeHash);

        // There are no static keys in this handshake.
        Assert.Empty(initiatorTransport.RemoteStaticPublicKey);

        // Transport works in both directions and is really encrypted.
        var ciphertext = initiatorTransport.Encrypt("hello"u8);
        Assert.False(ciphertext.AsSpan(0, 5).SequenceEqual("hello"u8));
        Assert.Equal("hello", Encoding.UTF8.GetString(responderTransport.Decrypt(ciphertext)));

        var back = responderTransport.Encrypt("hi back"u8);
        Assert.Equal("hi back", Encoding.UTF8.GetString(initiatorTransport.Decrypt(back)));
    }

    [Fact]
    public void Handshake_EachSessionHasItsOwnHashAndKeys()
    {
        var suite = CryptoSuites.Secure();
        var (a1, _) = Run(suite);
        var (a2, b2) = Run(suite);

        Assert.NotEqual(a1.HandshakeHash, a2.HandshakeHash);
        Assert.Throws<NoiseException>(() => b2.Decrypt(a1.Encrypt("x"u8)));
    }

    [Fact]
    public void Handshake_CarriesPayloads_TheSecondEncrypted()
    {
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        var first = initiator.WriteMessage("in the clear"u8);
        Assert.True(first.AsSpan(X25519Key + KemKey).SequenceEqual("in the clear"u8)); // no key yet
        Assert.Equal("in the clear", Encoding.UTF8.GetString(responder.ReadMessage(first)));

        var second = responder.WriteMessage("under the key"u8);
        Assert.False(second.AsSpan(X25519Key + KemKey + Tag, 13).SequenceEqual("under the key"u8));
        Assert.Equal("under the key", Encoding.UTF8.GetString(initiator.ReadMessage(second)));
    }

    [Theory]
    [InlineData(0)]     // the X25519 key
    [InlineData(40)]    // the KEM ciphertext
    [InlineData(1000)]
    [InlineData(1605)]  // the ciphertext's tag
    [InlineData(1620)]  // the payload's tag
    public void Handshake_TamperedSecondMessage_IsRejected(int index)
    {
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        responder.ReadMessage(initiator.WriteMessage());
        var second = responder.WriteMessage();
        second[index] ^= 0x01;

        Assert.Throws<NoiseException>(() => initiator.ReadMessage(second));
    }

    [Fact]
    public void Handshake_EncapsulationKeySwappedOnTheWay_IsRejected()
    {
        // Someone in the middle replaces the initiator's key with their own. The responder encapsulates to the wrong
        // key, and the two sides have hashed different keys: the initiator cannot open the reply.
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        var first = initiator.WriteMessage();
        responder.ReadMessage([.. first.AsSpan(0, X25519Key), .. suite.Kem.Generate().EncapsulationKey]);

        Assert.Throws<NoiseException>(() => initiator.ReadMessage(responder.WriteMessage()));
    }

    [Fact]
    public void Handshake_AgreementKeySwappedOnTheWay_IsRejected()
    {
        // The same with the X25519 key: the two sides hash different keys and derive different secrets.
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        var first = initiator.WriteMessage();
        responder.ReadMessage([.. suite.Agreement.Generate().PublicKey, .. first.AsSpan(X25519Key)]);

        Assert.Throws<NoiseException>(() => initiator.ReadMessage(responder.WriteMessage()));
    }

    [Fact]
    public void Handshake_BothSecretsGoIntoTheKeys()
    {
        // Fix every input, then change one side's X25519 key, then one side's KEM randomness. Each changes the
        // session: neither exchange is decoration.
        var suite = CryptoSuites.Secure();
        var seed = Sequence(64, start: 0x00);
        var a = suite.Agreement.Generate();
        var b = suite.Agreement.Generate();
        var other = suite.Agreement.Generate();

        byte[] Hash((byte[], byte[]) responderKey, byte start)
        {
            var initiator = new NoiseKemHandshakeState(suite, true,
                ephemeralFactory: () => (seed, suite.Kem.DeriveEncapsulationKey(seed)), agreementFactory: () => a);
            var responder = new NoiseKemHandshakeState(suite, false,
                encapsulate: key => Deterministic.Encapsulate(key, Sequence(32, start)), agreementFactory: () => responderKey);
            responder.ReadMessage(initiator.WriteMessage());
            initiator.ReadMessage(responder.WriteMessage());
            var transport = initiator.Split();
            return [.. transport.HandshakeHash, .. transport.Encrypt("x"u8)];
        }

        var baseline = Hash(b, 0x80);
        Assert.Equal(baseline, Hash(b, 0x80));
        Assert.NotEqual(baseline, Hash(other, 0x80));
        Assert.NotEqual(baseline, Hash(b, 0x81));
    }

    [Fact]
    public void Handshake_ALowOrderAgreementKey_IsRejected()
    {
        // An all-zero X25519 key gives an all-zero secret whatever the other side's key is. Accepting it would
        // leave the session resting on ML-KEM alone while looking as if it rested on both.
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        var first = initiator.WriteMessage();
        responder.ReadMessage([.. new byte[X25519Key], .. first.AsSpan(X25519Key)]);
        Assert.Throws<NoiseException>(() => responder.WriteMessage());

        var honest = new NoiseKemHandshakeState(suite, initiator: false);
        honest.ReadMessage(first);
        var second = honest.WriteMessage();
        Assert.Throws<NoiseException>(() => initiator.ReadMessage([.. new byte[X25519Key], .. second.AsSpan(X25519Key)]));
    }

    [Fact]
    public void Handshake_PrologueMismatch_IsRejected()
    {
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true, "one"u8.ToArray());
        var responder = new NoiseKemHandshakeState(suite, initiator: false, "two"u8.ToArray());

        responder.ReadMessage(initiator.WriteMessage());
        Assert.Throws<NoiseException>(() => initiator.ReadMessage(responder.WriteMessage()));
    }

    [Fact]
    public void Handshake_InvalidEncapsulationKey_IsRejected()
    {
        var suite = CryptoSuites.Secure();
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        var unreduced = new byte[KemKey];
        Array.Fill(unreduced, (byte)0xFF);
        responder.ReadMessage([.. suite.Agreement.Generate().PublicKey, .. unreduced]);

        Assert.Throws<NoiseException>(() => responder.WriteMessage());
    }

    [Fact]
    public void Handshake_ShortMessages_AreRejected()
    {
        var suite = CryptoSuites.Secure();

        // What a Noise_XX initiator sends first: 32 bytes. And an ML-KEM key with no X25519 key before it.
        Assert.Throws<NoiseException>(() => new NoiseKemHandshakeState(suite, initiator: false).ReadMessage(new byte[32]));
        Assert.Throws<NoiseException>(() => new NoiseKemHandshakeState(suite, initiator: false).ReadMessage(new byte[KemKey]));

        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        initiator.WriteMessage();
        Assert.Throws<NoiseException>(() => initiator.ReadMessage([.. suite.Agreement.Generate().PublicKey, .. new byte[64]]));
    }

    [Fact]
    public void Handshake_EnforcesTurnsAndCompletion()
    {
        var suite = CryptoSuites.Secure();
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);

        Assert.Throws<NoiseException>(() => responder.WriteMessage());
        Assert.Throws<NoiseException>(() => initiator.ReadMessage(new byte[1632]));
        Assert.Throws<NoiseException>(() => initiator.Split());

        responder.ReadMessage(initiator.WriteMessage());
        initiator.ReadMessage(responder.WriteMessage());

        Assert.Throws<NoiseException>(() => initiator.WriteMessage());
    }

    // --- Noise core on AES-256-GCM and SHA-512 -------------------------------------------------------------------

    /// <summary>
    /// Noise_XX_25519_AESGCM_SHA512 from the cacophony corpus. The KEM handshake has no public vectors, but it runs
    /// on the same symmetric state as this: the test pins the SHA-512 chaining, the truncation of a 64-byte HKDF
    /// output to a 32-byte key, the big-endian AESGCM nonce, and the split.
    /// </summary>
    [Fact]
    public void NoiseXX_OnAesGcmSha512_MatchesOfficialVector_ByteForByte()
    {
        const string prologue = "4a6f686e2047616c74";
        const string handshakeHash =
            "39f00604ced1d119476899b3cde9b7c970ef862897396f31d5df4340f2d65c58816a3e58a26f18f3d686e4c1d451129790977e56d857a86ce4b9db635b535334";
        (string Payload, string Ciphertext)[] messages =
        [
            ("4c756477696720766f6e204d69736573",
             "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573"),
            ("4d757272617920526f746862617264",
             "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843fd25f21a1797f62ac8960e3b8b37ba21dfd9b202859ad8f0011a179a0054b50205997c6746578d5bd7e8a2a1a9fa068b77f36ca8b1417ec18ad342d9734eb94eb89915ce5e9768358d5e29d7c624da"),
            ("462e20412e20486179656b",
             "5daf793909ca9cd970345c1bcd7d1612278fa941d8f62761bbbe278b7a3130c6c523872960931080fd3472c0499c214f45f03bb3389cc0a181176289251c30d67f5b7a59a5920f7d1b8aed"),
            ("4361726c204d656e676572", "11a6e4405bf638c751b57d0714c7b5138ab09e939c345d05a7fa6b"),
            ("4a65616e2d426170746973746520536179", "f2b926f127ba4ba6b40dfbc86101b20bb120f8d59a5babd665824d9dee31571af4"),
            ("457567656e2042f6686d20766f6e2042617765726b", "3e4b185189bb0bf4b535431344ee0726726f8632ba59b78a6b0cecffdf00b7dfe28320dc05"),
        ];

        var suite = CryptoSuites.Secure();
        var dh = suite.Agreement;
        (byte[], byte[]) Key(string hex) => (Bytes(hex), dh.DerivePublicKey(Bytes(hex)));

        var initiator = new NoiseHandshakeState(
            suite, initiator: true, Key("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"), Bytes(prologue),
            () => Key("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a"), NoiseCiphers.AesGcmSha512);
        var responder = new NoiseHandshakeState(
            suite, initiator: false, Key("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"), Bytes(prologue),
            () => Key("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"), NoiseCiphers.AesGcmSha512);

        for (var i = 0; i < 3; i++)
        {
            var (writer, reader) = i % 2 == 0 ? (initiator, responder) : (responder, initiator);
            var message = writer.WriteMessage(Bytes(messages[i].Payload));
            Assert.Equal(messages[i].Ciphertext, Hex(message));
            Assert.Equal(messages[i].Payload, Hex(reader.ReadMessage(message)));
        }

        var initiatorTransport = initiator.Split();
        var responderTransport = responder.Split();
        Assert.Equal(handshakeHash, Hex(initiatorTransport.HandshakeHash));
        Assert.Equal(handshakeHash, Hex(responderTransport.HandshakeHash));

        // Transport messages continue the alternation: resp -> init, init -> resp, resp -> init.
        for (var i = 3; i < messages.Length; i++)
        {
            var (writer, reader) = i % 2 == 0 ? (initiatorTransport, responderTransport) : (responderTransport, initiatorTransport);
            Assert.Equal(messages[i].Ciphertext, Hex(writer.Encrypt(Bytes(messages[i].Payload))));
            Assert.Equal(messages[i].Payload, Hex(reader.Decrypt(Bytes(messages[i].Ciphertext))));
        }
    }

    [Fact]
    public void AesGcm_MatchesTheGcmSpecificationVector()
    {
        // McGrew & Viega, "The Galois/Counter Mode of Operation", test case 16 (AES-256, 96-bit IV, with AAD).
        var key = Bytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        var nonce = Bytes("cafebabefacedbaddecaf888");
        var plaintext = Bytes(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        var aad = Bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        const string expected =
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" +
            "76fc6ece0f4e1768cddf8853bb2d551b";

        var aead = CryptoSuites.Secure().Aead;
        Assert.Equal(expected, Hex(aead.Seal(key, nonce, plaintext, aad)));
        Assert.Equal(plaintext, aead.Open(key, nonce, Bytes(expected), aad));
    }

    [Fact]
    public void AesGcm_AgreesWithThePlatformImplementation()
    {
        var aead = CryptoSuites.Secure().Aead;
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var aad = RandomNumberGenerator.GetBytes(64);

        foreach (var length in new[] { 0, 1, 15, 16, 17, 1000 })
        {
            var plaintext = RandomNumberGenerator.GetBytes(length);
            var ciphertext = new byte[length];
            var tag = new byte[16];
            using (var platform = new AesGcm(key, 16))
                platform.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            Assert.Equal(Hex([.. ciphertext, .. tag]), Hex(aead.Seal(key, nonce, plaintext, aad)));
        }
    }

    [Fact]
    public void AesGcm_RefusesTamperingAndOtherSizes()
    {
        var aead = CryptoSuites.Secure().Aead;
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = new byte[12];
        var sealedBytes = aead.Seal(key, nonce, "payload"u8, "ad"u8);

        Assert.NotNull(aead.Open(key, nonce, sealedBytes, "ad"u8));
        Assert.Null(aead.Open(key, nonce, sealedBytes, "AD"u8));
        sealedBytes[0] ^= 1;
        Assert.Null(aead.Open(key, nonce, sealedBytes, "ad"u8));
        Assert.Null(aead.Open(key, nonce, new byte[15], "ad"u8));

        // AES-256 with a 96-bit nonce, and nothing else.
        Assert.Throws<ArgumentException>(() => aead.Seal(new byte[16], nonce, "x"u8, []));
        Assert.Throws<ArgumentException>(() => aead.Seal(key, new byte[16], "x"u8, []));
    }

    [Fact]
    public void HkdfSha512_AgreesWithThePlatformImplementation()
    {
        var kdf = CryptoSuites.Secure().Kdf512;
        var ikm = RandomNumberGenerator.GetBytes(32);
        var salt = RandomNumberGenerator.GetBytes(64);
        var info = "info"u8.ToArray();

        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, 128, salt, info), kdf.DeriveKey(ikm, salt, info, 128));
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, 20, salt: null, info), kdf.DeriveKey(ikm, [], info, 20));

        // The SHA-256 one is unchanged.
        Assert.Equal(HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 80, salt, info), CryptoSuites.Secure().Kdf256.DeriveKey(ikm, salt, info, 80));
    }

    // --- Specification vector ------------------------------------------------------------------------------------

    /// <summary>
    /// Regenerates the handshake vector in spec/test-vectors and fails if the committed file differs. To write the
    /// file after a deliberate change, run once with CUPRINET_WRITE_VECTORS=1.
    /// </summary>
    [Fact]
    public void Handshake_MatchesTheCommittedSpecificationVector()
    {
        var suite = CryptoSuites.Secure();
        var seed = Sequence(64, start: 0x00);          // the initiator's ML-KEM seed, d ‖ z
        var randomness = Sequence(32, start: 0x80);    // the responder's encapsulation randomness, m
        var initiatorAgreement = Sequence(32, start: 0x40);   // the two X25519 private keys
        var responderAgreement = Sequence(32, start: 0xC0);

        var initiator = new NoiseKemHandshakeState(
            suite, initiator: true, ephemeralFactory: () => (seed, suite.Kem.DeriveEncapsulationKey(seed)),
            agreementFactory: () => (initiatorAgreement, suite.Agreement.DerivePublicKey(initiatorAgreement)));
        var responder = new NoiseKemHandshakeState(
            suite, initiator: false, encapsulate: key => Deterministic.Encapsulate(key, randomness),
            agreementFactory: () => (responderAgreement, suite.Agreement.DerivePublicKey(responderAgreement)));

        var first = initiator.WriteMessage();
        responder.ReadMessage(first);
        var second = responder.WriteMessage();
        initiator.ReadMessage(second);

        var initiatorTransport = initiator.Split();
        var responderTransport = responder.Split();
        var plaintext = "cuprinet"u8.ToArray();

        var generated = new JsonArray(new JsonObject
        {
            ["spec"] = "04-conjunction",
            ["section"] = "4.2",
            ["name"] = "handshake/basic",
            ["inputs"] = new JsonObject
            {
                ["protocol_name"] = NoiseKemHandshakeState.ProtocolName,
                ["prologue"] = "",
                ["initiator_x25519_private_key"] = Hex(initiatorAgreement),
                ["responder_x25519_private_key"] = Hex(responderAgreement),
                ["initiator_kem_seed"] = Hex(seed),
                ["responder_encapsulation_randomness"] = Hex(randomness),
                ["transport_plaintext"] = Hex(plaintext),
            },
            ["output"] = new JsonObject
            {
                ["message_1"] = Hex(first),
                ["message_2"] = Hex(second),
                ["handshake_hash"] = Hex(initiatorTransport.HandshakeHash),
                ["initiator_to_responder_1"] = Hex(initiatorTransport.Encrypt(plaintext)),
                ["initiator_to_responder_2"] = Hex(initiatorTransport.Encrypt(plaintext)),
                ["responder_to_initiator_1"] = Hex(responderTransport.Encrypt(plaintext)),
            },
            ["expect"] = "accept",
        });

        var path = Path.Combine(RepositoryRoot(), "spec", "test-vectors", "04-conjunction.json");
        if (Environment.GetEnvironmentVariable("CUPRINET_WRITE_VECTORS") == "1")
            File.WriteAllText(path, generated.ToJsonString(new JsonSerializerOptions { WriteIndented = true }).ReplaceLineEndings("\n") + "\n");

        Assert.True(File.Exists(path), $"{path} is missing; run once with CUPRINET_WRITE_VECTORS=1.");
        var committed = JsonNode.Parse(File.ReadAllText(path));
        Assert.True(JsonNode.DeepEquals(committed, generated), "The handshake no longer produces the committed vector.");
    }

    private static (NoiseTransport Initiator, NoiseTransport Responder) Run(ICryptoSuite suite)
    {
        var initiator = new NoiseKemHandshakeState(suite, initiator: true);
        var responder = new NoiseKemHandshakeState(suite, initiator: false);
        responder.ReadMessage(initiator.WriteMessage());
        initiator.ReadMessage(responder.WriteMessage());
        return (initiator.Split(), responder.Split());
    }

    private static string RepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "CupriNet.slnx")))
                return directory.FullName;
        }

        throw new InvalidOperationException("Could not find the repository root from the test directory.");
    }

    private static byte[] Sequence(int length, byte start)
    {
        var bytes = new byte[length];
        for (var i = 0; i < length; i++)
            bytes[i] = (byte)(start + i);
        return bytes;
    }

    private static byte[] Bytes(string hex) => Convert.FromHexString(hex);

    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
}
