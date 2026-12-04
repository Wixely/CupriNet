using System.Security.Cryptography;
using CupriNet.Alembic;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The managed, constant-time AES-256-GCM: the cipher for where the CPU's AES instructions cannot be reached, a
/// browser above all. It has to produce the bytes every other AES-256-GCM does, because nothing on the wire says
/// which implementation a peer runs. So it is held to published vectors, and to the platform's own cipher over
/// every length that crosses a block or a batch of four.
/// </summary>
public class ConstantTimeAesGcmTests
{
    private static readonly ConstantTimeAes256Gcm Cipher = new();

    // The AES-256 cases of the GCM specification's test vectors (McGrew and Viega, cases 13 to 16).
    [Theory]
    [InlineData(
        "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "", "",
        "530f8afbc74536b9a963b4f1c4cb738b")]
    [InlineData(
        "0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000",
        "00000000000000000000000000000000", "",
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")]
    [InlineData(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015adb094dac5d93471bdec1a502270e3cc6c")]
    [InlineData(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b")]
    public void ItMatchesThePublishedVectors(string key, string nonce, string plaintext, string associatedData, string expected)
    {
        var k = Convert.FromHexString(key);
        var n = Convert.FromHexString(nonce);
        var p = Convert.FromHexString(plaintext);
        var a = Convert.FromHexString(associatedData);

        var sealedBytes = Cipher.Seal(k, n, p, a);
        Assert.Equal(expected, Convert.ToHexStringLower(sealedBytes));
        Assert.Equal(p, Cipher.Open(k, n, sealedBytes, a));
    }

    [Fact]
    public void ItMatchesThePlatformCipher_AtEveryLengthAcrossABlockAndABatch()
    {
        var random = new Random(20261204);
        var key = new byte[32];
        var nonce = new byte[12];

        // Every length up to five batches of four blocks, then some long ones, each with a fresh key and nonce.
        var lengths = Enumerable.Range(0, 321).Concat([1000, 4095, 4096, 4097, 65536, 100_001]);
        foreach (var length in lengths)
        {
            random.NextBytes(key);
            random.NextBytes(nonce);
            var plaintext = new byte[length];
            random.NextBytes(plaintext);
            var associatedData = new byte[length % 53];
            random.NextBytes(associatedData);

            var ciphertext = new byte[length];
            var tag = new byte[16];
            using (var platform = new AesGcm(key, 16))
                platform.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
            byte[] expected = [.. ciphertext, .. tag];

            Assert.Equal(expected, Cipher.Seal(key, nonce, plaintext, associatedData));
            Assert.Equal(plaintext, Cipher.Open(key, nonce, expected, associatedData));
        }
    }

    [Fact]
    public void ItMatchesTheSuiteCipher_SoEitherEndMayRunEither()
    {
        var suite = CryptoSuites.Secure();
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = RandomNumberGenerator.GetBytes(777);

        var here = Cipher.Seal(key, nonce, plaintext, "ad"u8);
        Assert.Equal(suite.Aead.Seal(key, nonce, plaintext, "ad"u8), here);
        Assert.Equal(plaintext, suite.Aead.Open(key, nonce, here, "ad"u8));
        Assert.Equal(plaintext, Cipher.Open(key, nonce, suite.Aead.Seal(key, nonce, plaintext, "ad"u8), "ad"u8));
    }

    [Fact]
    public void AnythingAltered_DoesNotOpen()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = RandomNumberGenerator.GetBytes(100);
        var sealedBytes = Cipher.Seal(key, nonce, plaintext, "ad"u8);

        // Every byte of the ciphertext and of the tag, one bit at a time.
        for (var i = 0; i < sealedBytes.Length; i++)
        {
            var altered = (byte[])sealedBytes.Clone();
            altered[i] ^= 0x40;
            Assert.Null(Cipher.Open(key, nonce, altered, "ad"u8));
        }

        Assert.Null(Cipher.Open(key, nonce, sealedBytes, "da"u8));
        Assert.Null(Cipher.Open(key, nonce, sealedBytes, []));
        Assert.Null(Cipher.Open(key, nonce, sealedBytes.AsSpan(0, 15), "ad"u8));
        Assert.Null(Cipher.Open(key, nonce, sealedBytes.AsSpan(0, sealedBytes.Length - 1), "ad"u8));

        var otherKey = (byte[])key.Clone();
        otherKey[31] ^= 1;
        Assert.Null(Cipher.Open(otherKey, nonce, sealedBytes, "ad"u8));

        var otherNonce = (byte[])nonce.Clone();
        otherNonce[0] ^= 1;
        Assert.Null(Cipher.Open(key, otherNonce, sealedBytes, "ad"u8));
    }

    [Theory]
    [InlineData(16, 12)]
    [InlineData(24, 12)]
    [InlineData(32, 8)]
    [InlineData(32, 16)]
    public void OnlyA256BitKeyAndA96BitNonce_AreTaken(int keyBytes, int nonceBytes)
    {
        Assert.Throws<ArgumentException>(() => Cipher.Seal(new byte[keyBytes], new byte[nonceBytes], [], []));
        Assert.Throws<ArgumentException>(() => Cipher.Open(new byte[keyBytes], new byte[nonceBytes], new byte[16], []));
    }
}
