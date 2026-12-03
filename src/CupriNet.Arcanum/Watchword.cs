using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using CupriNet.Marks;

namespace CupriNet.Arcanum;

/// <summary>How a Watchword is hardened into a channel's root key. The value is its CupriMark ordinal.</summary>
public enum WatchwordHardener : byte
{
    /// <summary>Argon2id. Memory-hard, and the default.</summary>
    Argon2id = 1,

    /// <summary>PBKDF2-HMAC-SHA-512. Much cheaper to attack; for deployments that may only use it.</summary>
    Pbkdf2 = 2,
}

/// <summary>
/// A channel code: <c>Appellation#Obscuration</c>. The Appellation is a human-readable name (never
/// containing '#'); the Obscuration is a random salt (≥16 bytes, Base64Url-encoded). Both parts are
/// mandatory. Security rests entirely on the Obscuration — the name is cosmetic. Anyone holding the full
/// Watchword can discover the channel and attempt the Consecration handshake, so it is a shared secret.
///
/// <para>A Watchword also says how it is hardened. The hardener decides where the channel lives on the overlay,
/// so it is the channel creator's choice and cannot be negotiated between two members: it is written into the code,
/// as <c>Appellation#2.Obscuration</c> for <see cref="WatchwordHardener.Pbkdf2"/>. A code with no such mark is
/// <see cref="WatchwordHardener.Argon2id"/>, which is every code from before the choice existed.</para>
/// </summary>
public sealed class Watchword
{
    /// <summary>Minimum salt length: 128 bits.</summary>
    public const int MinObscurationBytes = 16;

    /// <summary>Maximum salt length accepted when parsing (bounds Argon2 salt from untrusted input).</summary>
    public const int MaxObscurationBytes = 64;

    /// <summary>Upper bound on the (normalized) name length.</summary>
    public const int MaxAppellationLength = 256;

    /// <summary>Separates the hardener mark from the salt. Not a Base64Url character, so no salt contains it.</summary>
    private const char HardenerSeparator = '.';

    private Watchword(string appellation, byte[] obscuration, WatchwordHardener hardener)
    {
        Appellation = appellation;
        Obscuration = obscuration;
        Hardener = hardener;
    }

    /// <summary>The human-readable channel name (Unicode NFC, no '#').</summary>
    public string Appellation { get; }

    /// <summary>The random salt.</summary>
    public byte[] Obscuration { get; }

    /// <summary>How this channel's root key is derived from the two parts above.</summary>
    public WatchwordHardener Hardener { get; }

    /// <summary>Creates a Watchword for a name with a fresh random Obscuration.</summary>
    public static Watchword Generate(
        string appellation, int obscurationBytes = MinObscurationBytes, WatchwordHardener hardener = WatchwordHardener.Argon2id)
    {
        ArgumentException.ThrowIfNullOrEmpty(appellation);
        ArgumentOutOfRangeException.ThrowIfLessThan(obscurationBytes, MinObscurationBytes);
        if (!IsUsable(hardener))
            throw new ArgumentOutOfRangeException(nameof(hardener));

        var normalized = Normalize(appellation);
        if (!IsValidAppellation(normalized))
            throw new ArgumentException("Appellation must be non-empty and must not contain '#'.", nameof(appellation));

        return new Watchword(normalized, RandomNumberGenerator.GetBytes(obscurationBytes), hardener);
    }

    /// <summary>Parses a <c>name#salt</c> code. Returns false for any malformed or under-length input.</summary>
    public static bool TryParse(string code, out Watchword watchword)
    {
        watchword = null!;
        if (string.IsNullOrEmpty(code))
            return false;

        var separator = code.LastIndexOf('#');
        if (separator <= 0 || separator == code.Length - 1)
            return false;

        var name = code[..separator];
        var saltText = code[(separator + 1)..];
        if (name.Contains('#')) // more than one separator => ambiguous
            return false;

        var hardener = WatchwordHardener.Argon2id;
        var mark = saltText.IndexOf(HardenerSeparator);
        if (mark >= 0)
        {
            // One spelling per channel: the default is written with no mark, so "1." is not a second way to say it,
            // and neither is a leading zero.
            var digits = saltText.AsSpan(0, mark);
            if (digits.Length is 0 or > 3 || digits[0] == '0' || digits.ContainsAnyExceptInRange('0', '9')
                || !byte.TryParse(digits, out var ordinal) || ordinal == (byte)WatchwordHardener.Argon2id)
                return false;
            hardener = (WatchwordHardener)ordinal;
            saltText = saltText[(mark + 1)..];
        }

        if (!IsUsable(hardener))
            return false;

        byte[] salt;
        try
        {
            salt = Base64Url.DecodeFromChars(saltText);
        }
        catch (Exception)
        {
            return false;
        }

        if (salt.Length is < MinObscurationBytes or > MaxObscurationBytes)
            return false;

        var normalized = Normalize(name);
        if (!IsValidAppellation(normalized))
            return false;

        watchword = new Watchword(normalized, salt, hardener);
        return true;
    }

    /// <summary>Renders the canonical <c>name#salt</c> form.</summary>
    public override string ToString() => Hardener == WatchwordHardener.Argon2id
        ? $"{Appellation}#{Base64Url.EncodeToString(Obscuration)}"
        : $"{Appellation}#{(byte)Hardener}{HardenerSeparator}{Base64Url.EncodeToString(Obscuration)}";

    /// <summary>A hardener this build knows and its catalogue still accepts.</summary>
    private static bool IsUsable(WatchwordHardener hardener)
        => Enum.IsDefined(hardener) && CupriMarks.Accepts(CupriMarks.Watchword, (byte)hardener);

    private static string Normalize(string name) => name.Normalize(NormalizationForm.FormC);

    private static bool IsValidAppellation(string normalized)
        => normalized.Length is > 0 and <= MaxAppellationLength && !normalized.Contains('#');
}
