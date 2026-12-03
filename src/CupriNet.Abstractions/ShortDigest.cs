using System.Security.Cryptography;

namespace CupriNet.Abstractions;

/// <summary>
/// The protocol's hash where a value has 32 bytes to live in: SHA-384, cut to its first 32. Where there is room
/// for all 48 bytes the whole SHA-384 is used instead.
/// </summary>
public static class ShortDigest
{
    /// <summary>Length in bytes.</summary>
    public const int Size = 32;

    public static byte[] Of(ReadOnlySpan<byte> data) => SHA384.HashData(data)[..Size];
}
