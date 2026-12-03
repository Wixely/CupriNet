using System.Security.Cryptography;

namespace CupriNet.Alembic;

/// <summary>
/// SHA-2 hashing via the .NET BCL. Hashing is not a secrecy boundary, so this real implementation is
/// used even by the insecure Simulacrum — a Sigil must be a genuine SHA-384 from day one.
/// </summary>
public sealed class BclHashProvider : IHashProvider
{
    public byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    public byte[] Sha384(ReadOnlySpan<byte> data) => SHA384.HashData(data);

    public byte[] Sha512(ReadOnlySpan<byte> data) => SHA512.HashData(data);
}

/// <summary>
/// PBKDF2-HMAC-SHA-512 (SP 800-132, RFC 8018). The iteration count is fixed by the protocol: changing it derives a
/// different channel from the same Watchword.
/// </summary>
public sealed class Pbkdf2Hardener(int iterations = Pbkdf2Hardener.ProtocolIterations) : IPasswordHardener
{
    /// <summary>The count a channel's keys are derived with.</summary>
    public const int ProtocolIterations = 600_000;

    public byte[] Harden(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA512, length);
    }
}

/// <summary>
/// HKDF (RFC 5869) implemented directly over HMAC, with SHA-256 unless another hash is named. We do NOT use
/// <c>HKDF.DeriveKey</c>: its OpenSSL-backed path on Linux rejects <em>empty</em> input key material, whereas
/// Windows/CNG accepts it — and Noise's <c>Split()</c> derives its transport keys with an empty IKM, so relying on
/// the BCL HKDF makes every handshake fail on Linux. HMAC over an empty message is well-defined and portable, so
/// this is correct everywhere and produces the exact RFC 5869 output.
/// </summary>
public sealed class BclHkdf : IKdf
{
    private readonly HashAlgorithmName _hash;
    private readonly int _hashLen;

    public BclHkdf()
        : this(HashAlgorithmName.SHA256)
    {
    }

    public BclHkdf(HashAlgorithmName hash)
    {
        _hash = hash;
        _hashLen = hash == HashAlgorithmName.SHA256 ? 32
            : hash == HashAlgorithmName.SHA384 ? 48
            : hash == HashAlgorithmName.SHA512 ? 64
            : throw new ArgumentException("HKDF supports SHA-256, SHA-384 and SHA-512.", nameof(hash));
    }

    public byte[] DeriveKey(ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, 255 * _hashLen);

        // Extract: PRK = HMAC(salt, IKM). An empty salt is treated as HashLen zero bytes (RFC 5869 §2.2).
        var saltKey = salt.IsEmpty ? new byte[_hashLen] : salt.ToArray();
        byte[] prk;
        using (var extract = IncrementalHash.CreateHMAC(_hash, saltKey))
        {
            extract.AppendData(inputKeyMaterial);
            prk = extract.GetHashAndReset();
        }

        // Expand: T(0) = empty; T(i) = HMAC(PRK, T(i-1) || info || i); OKM = T(1) || T(2) || … (RFC 5869 §2.3).
        var okm = new byte[length];
        Span<byte> block = stackalloc byte[_hashLen];
        var blockLength = 0;
        var produced = 0;
        byte counter = 1;
        while (produced < length)
        {
            using var hmac = IncrementalHash.CreateHMAC(_hash, prk);
            hmac.AppendData(block[..blockLength]);
            hmac.AppendData(info);
            hmac.AppendData([counter]);
            hmac.GetHashAndReset(block);
            blockLength = _hashLen;

            var take = Math.Min(_hashLen, length - produced);
            block[..take].CopyTo(okm.AsSpan(produced));
            produced += take;
            counter++;
        }
        return okm;
    }
}
