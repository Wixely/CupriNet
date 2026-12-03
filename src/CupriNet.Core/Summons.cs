using System.Buffers.Text;
using CupriNet.Abstractions;
using CupriNet.Codex;
using CupriNet.Marks;

namespace CupriNet.Core;

/// <summary>
/// A short link: which node, on which network, and where to find it. It is the link for anything too small to
/// carry an <see cref="Intonation"/> — a QR code above all, since an Intonation holds a Seal's public key and
/// signature and runs to several kilobytes.
///
/// <para>A Summons is not signed, and does not need to be. Whoever follows it pins the <see cref="Sigil"/> in the
/// Conjunction, so only the node that holds that Seal can answer; a Summons that was altered on the way either
/// names a different node, which is what a forged signed link would do too, or names addresses where that node is
/// not found. What it gives up against an Intonation is everything a signature vouches for: an expiry, referrals,
/// relay routes, a Shrine, a browser endpoint.</para>
/// </summary>
public sealed record Summons
{
    /// <summary>The most addresses a Summons carries.</summary>
    public const int MaxBeacons = 4;

    /// <summary>The URL prefix for a Summons.</summary>
    public const string Prefix = "cuprinet://summon/";

    public required Concordium Network { get; init; }

    /// <summary>The node to reach. This is what the connection is pinned to.</summary>
    public required Sigil Sigil { get; init; }

    public required IReadOnlyList<Beacon> Beacons { get; init; }

    /// <summary>Renders this Summons as its <c>cuprinet://summon/…</c> URL.</summary>
    public string ToUri()
    {
        var w = new CodexWriter();
        w.WriteByte(checked((byte)CupriMarks.Supported(CupriMarks.Summons).Max));
        w.WriteString(Network.Value);
        w.WriteBytes(Sigil.Span);
        BeaconCodec.Write(w, Beacons, MaxBeacons);
        return Prefix + Base64Url.EncodeToString(w.ToArray());
    }

    /// <summary>Parses a <c>cuprinet://summon/…</c> URL. False for anything malformed or of a version not accepted.</summary>
    public static bool TryParse(string uri, out Summons summons)
    {
        summons = null!;
        if (string.IsNullOrEmpty(uri) || uri.Length > 1024 || !uri.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        try
        {
            var r = new CodexReader(Base64Url.DecodeFromChars(uri.AsSpan(Prefix.Length)));
            if (!CupriMarks.Accepts(CupriMarks.Summons, r.ReadByte()))
                return false;
            var network = new Concordium(r.ReadString());
            var sigil = r.ReadBytes();
            if (sigil.Length != Sigil.Size)
                return false;
            var mark = new Sigil(sigil);
            var beacons = BeaconCodec.Read(ref r, MaxBeacons);
            if (!r.End)
                return false;
            summons = new Summons { Network = network, Sigil = mark, Beacons = beacons };
            return true;
        }
        catch (Exception e) when (e is FormatException or CodexFormatException or ArgumentException)
        {
            return false;
        }
    }
}
