using System.Reflection;
using System.Security.Cryptography;
using CupriNet.Alembic;
using CupriNet.Persistence;
using CupriNet.Rites;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The suite's cipher is AES-256-GCM and its key derivation HKDF-SHA-384. These cover what that changed above the
/// transport: stored data written under the earlier cipher, and the limit GCM puts on a Veil key.
/// </summary>
public class SymmetricLayerTests
{
    [Fact]
    public void TheSuiteCipher_IsAes256Gcm_AndItsKdf_IsHkdfSha384()
    {
        var suite = CryptoSuites.Secure();
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = "above the transport"u8.ToArray();

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        using (var platform = new AesGcm(key, 16))
            platform.Encrypt(nonce, plaintext, ciphertext, tag, "ad"u8);
        Assert.Equal([.. ciphertext, .. tag], suite.Aead.Seal(key, nonce, plaintext, "ad"u8));

        Assert.Equal(
            HKDF.DeriveKey(HashAlgorithmName.SHA384, key, 32, nonce, "info"u8.ToArray()),
            suite.Kdf.DeriveKey(key, nonce, "info"u8, 32));
    }

    [Fact]
    public void ProtocolHashes_AreSha384()
    {
        var token = RandomNumberGenerator.GetBytes(40);

        // Where a value has 32 bytes to live in, it is SHA-384 cut to 32.
        Assert.Equal(SHA384.HashData(token)[..32], CupriNet.Abstractions.ShortDigest.Of(token));
        Assert.Equal(SHA384.HashData(token)[..32], CupriNet.Concordance.RoutingKey.FromToken(token).Span.ToArray());

        // A Tribute is ground over SHA-384("cuprinet/tribute/v1" ‖ subject ‖ nonce).
        var nonce = CupriNet.Concordance.Tribute.Solve(token, 8);
        byte[] ground = [.. "cuprinet/tribute/v1"u8, .. token, .. nonce];
        Assert.True(CupriNet.Concordance.Tribute.LeadingZeroBits(SHA384.HashData(ground)) >= 8);
        Assert.True(CupriNet.Concordance.Tribute.Verify(token, nonce, 8));
    }

    [Fact]
    public void StoredData_IsWrittenInTheCurrentFormat()
    {
        var suite = CryptoSuites.Secure();
        var protector = new AeadDataProtector(suite, RandomNumberGenerator.GetBytes(32));

        var blob = protector.Protect("secret"u8);
        Assert.Equal(0x02, blob[0]);
        Assert.Equal(1 + 12 + 6 + 16, blob.Length);
        Assert.Equal("secret"u8.ToArray(), protector.Unprotect(blob));

        blob[^1] ^= 1;
        Assert.Throws<CryptographicException>(() => protector.Unprotect(blob));
    }

    [Fact]
    public void StoredData_FromBeforeTheFormatByte_StillOpens()
    {
        var suite = CryptoSuites.Secure();
        var master = RandomNumberGenerator.GetBytes(32);
        var protector = new AeadDataProtector(suite, master);

        // As an earlier build wrote it: nonce ‖ ciphertext ‖ tag, under ChaCha20-Poly1305.
        byte[] Legacy(byte[] nonce) => [.. nonce, .. suite.ChaCha20Poly1305.Seal(master, nonce, "an old identity"u8, [])];

        Assert.Equal("an old identity"u8.ToArray(), protector.Unprotect(Legacy(RandomNumberGenerator.GetBytes(12))));

        // One old blob in 256 happens to begin with the new format's byte. It must open too.
        var unlucky = RandomNumberGenerator.GetBytes(12);
        unlucky[0] = 0x02;
        Assert.Equal("an old identity"u8.ToArray(), protector.Unprotect(Legacy(unlucky)));

        // And it is not opened under another key.
        var other = new AeadDataProtector(suite, RandomNumberGenerator.GetBytes(32));
        Assert.Throws<CryptographicException>(() => other.Unprotect(Legacy(unlucky)));
    }

    [Fact]
    public void AVeilKey_StopsSealingAtTheGcmLimit()
    {
        var suite = CryptoSuites.Secure();
        var session = RandomNumberGenerator.GetBytes(32);
        var sealing = new VeilCipher(session, suite, "epistle", VeilRole.Initiator);
        var opening = new VeilCipher(session, suite, "epistle", VeilRole.Responder);
        Assert.Equal(1L << 32, VeilCipher.MaxFrames);

        // Wind the counter to one short of the limit rather than seal four billion frames.
        var sent = typeof(VeilCipher).GetField("_sent", BindingFlags.Instance | BindingFlags.NonPublic)!;
        sent.SetValue(sealing, VeilCipher.MaxFrames - 1);

        Assert.NotNull(opening.Open(sealing.Seal("the last one"u8)));
        Assert.Throws<InvalidOperationException>(() => sealing.Seal("one too many"u8));
    }
}
