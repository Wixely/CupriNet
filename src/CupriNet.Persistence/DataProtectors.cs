using System.Security.Cryptography;
using CupriNet.Abstractions;
using CupriNet.Alembic;

namespace CupriNet.Persistence;

/// <summary>A pass-through protector: stores bytes unprotected. Development / seam-first default only.</summary>
public sealed class NullDataProtector : IDataProtector
{
    public byte[] Protect(ReadOnlySpan<byte> plaintext) => plaintext.ToArray();

    public byte[] Unprotect(ReadOnlySpan<byte> protectedData) => protectedData.ToArray();
}

/// <summary>
/// Protects data with AES-256-GCM under a fixed master key. The output is <c>0x02 || nonce || ciphertext+tag</c>,
/// and the format byte is authenticated. A blob written before the format byte existed is
/// <c>nonce || ciphertext+tag</c> under ChaCha20-Poly1305; those are still opened, and are written back in the
/// current format the next time they are saved. Under the Simulacrum this is a pass-through with the same framing.
/// </summary>
public sealed class AeadDataProtector : IDataProtector
{
    /// <summary>The format this build writes.</summary>
    private const byte Format = 0x02;

    private readonly IAead _aead;
    private readonly IAead _legacy;
    private readonly byte[] _masterKey;

    public AeadDataProtector(ICryptoSuite suite, ReadOnlyMemory<byte> masterKey)
    {
        ArgumentNullException.ThrowIfNull(suite);
        _aead = suite.Aead;
        _legacy = suite.ChaCha20Poly1305;
        if (masterKey.Length != _aead.KeySize)
            throw new ArgumentException($"Master key must be {_aead.KeySize} bytes for {suite.Name}.", nameof(masterKey));
        _masterKey = masterKey.ToArray();
    }

    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        var nonce = RandomNumberGenerator.GetBytes(_aead.NonceSize);
        var sealed_ = _aead.Seal(_masterKey, nonce, plaintext, associatedData: [Format]);

        var output = new byte[1 + nonce.Length + sealed_.Length];
        output[0] = Format;
        nonce.CopyTo(output, 1);
        sealed_.CopyTo(output, 1 + nonce.Length);
        return output;
    }

    public byte[] Unprotect(ReadOnlySpan<byte> protectedData)
    {
        if (protectedData.Length < _legacy.NonceSize + _legacy.TagSize)
            throw new CryptographicException("Protected blob is too short.");

        if (protectedData[0] == Format && protectedData.Length >= 1 + _aead.NonceSize + _aead.TagSize)
        {
            var body = protectedData[1..];
            var opened = _aead.Open(_masterKey, body[.._aead.NonceSize], body[_aead.NonceSize..], associatedData: [Format]);
            if (opened is not null)
                return opened;
            // Not conclusive: an older blob begins with a random nonce, and one in 256 of those begins with this byte.
        }

        return _legacy.Open(_masterKey, protectedData[.._legacy.NonceSize], protectedData[_legacy.NonceSize..], associatedData: [])
               ?? throw new CryptographicException("Protected blob failed authentication.");
    }
}
