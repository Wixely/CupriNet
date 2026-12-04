using System.Buffers.Text;
using CupriNet.Abstractions;
using CupriNet.Codex;
using CupriNet.Marks;

namespace CupriNet.Core;

/// <summary>What the <see cref="Summons.Sigil"/> of a Summons names.</summary>
public enum SummonsKind : byte
{
    /// <summary>A node. Following the Summons pairs with it.</summary>
    Node = 0,

    /// <summary>A Shrine, by its Signet's Sigil (its <c>cupri1…</c> address). Following the Summons visits it.</summary>
    Shrine = 1,
}

/// <summary>
/// A short link: which node or Shrine, on which network, and where to find it. It is the link for anything too
/// small to carry an <see cref="Intonation"/> — a QR code above all, since an Intonation holds a Seal's public key
/// and signature and runs to several kilobytes.
///
/// <para>A Summons is not signed, and does not need to be. Whoever follows it pins the <see cref="Sigil"/> in the
/// Conjunction, so only the holder of that Seal can answer; a Summons that was altered on the way either names a
/// different Seal, which is what a forged signed link would do too, or names addresses where that Seal is not
/// found. What it gives up against an Intonation is everything a signature vouches for: an expiry, referrals,
/// relay routes.</para>
///
/// <para>A Summons names a node <b>or</b> a Shrine, never both. A visit to a Shrine never shows the node that
/// hosts it, and a link that carried both Sigils would tie them together for everyone who saw it.</para>
/// </summary>
public sealed record Summons
{
    /// <summary>The most addresses a Summons carries.</summary>
    public const int MaxBeacons = 4;

    /// <summary>The longest URL accepted. A QR code at error-correction level M holds 2331 bytes.</summary>
    public const int MaxUriLength = 2048;

    /// <summary>The URL prefix for a Summons.</summary>
    public const string Prefix = "cuprinet://summon/";

    public required Concordium Network { get; init; }

    /// <summary>Whether <see cref="Sigil"/> is a node's or a Shrine's.</summary>
    public SummonsKind Kind { get; init; } = SummonsKind.Node;

    /// <summary>The node or Shrine to reach. This is what the connection is pinned to.</summary>
    public required Sigil Sigil { get; init; }

    /// <summary>
    /// Where to find it. For a Shrine, a beacon's port is where Pilgrims are served over TCP, and 0 says they are
    /// not served over TCP at that host; the host is still what <see cref="WebRtc"/> is dialled at.
    /// </summary>
    public required IReadOnlyList<Beacon> Beacons { get; init; }

    /// <summary>
    /// The WebRTC endpoint a browser dials, at the hosts in <see cref="Beacons"/>, or null. Unsigned like the rest:
    /// a false DTLS fingerprint gets an attacker a DataChannel, and the Conjunction over it still fails the pin.
    /// </summary>
    public WebRtcEndpoint? WebRtc { get; init; }

    /// <summary>The <c>cupri1…</c> address this Summons names, or null when it names a node.</summary>
    public string? ShrineAddress => Kind == SummonsKind.Shrine ? Bech32.Fingerprint(Sigil) : null;

    /// <summary>Renders this Summons as its <c>cuprinet://summon/…</c> URL.</summary>
    public string ToUri()
    {
        var w = new CodexWriter();
        w.WriteByte(checked((byte)CupriMarks.Supported(CupriMarks.Summons).Max));
        w.WriteString(Network.Value);
        w.WriteByte((byte)Kind);
        w.WriteBytes(Sigil.Span);
        BeaconCodec.Write(w, Beacons, MaxBeacons);
        // A WebRTC block begins with its own version, which is never 0, so 0 says there is none.
        if (WebRtc is null)
            w.WriteByte(0);
        else
            WebRtcCodec.Write(w, WebRtc);
        return Prefix + Base64Url.EncodeToString(w.ToArray());
    }

    /// <summary>Parses a <c>cuprinet://summon/…</c> URL. False for anything malformed or of a version not accepted.</summary>
    public static bool TryParse(string uri, out Summons summons)
    {
        summons = null!;
        if (string.IsNullOrEmpty(uri) || uri.Length > MaxUriLength || !uri.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        try
        {
            var r = new CodexReader(Base64Url.DecodeFromChars(uri.AsSpan(Prefix.Length)));
            var version = r.ReadByte();
            if (!CupriMarks.Accepts(CupriMarks.Summons, version))
                return false;
            var network = new Concordium(r.ReadString());

            // v1 named a node and nothing else: no kind, no WebRTC endpoint.
            var kind = SummonsKind.Node;
            if (version >= 2)
            {
                kind = (SummonsKind)r.ReadByte();
                if (kind is not (SummonsKind.Node or SummonsKind.Shrine))
                    return false;
            }

            var sigil = r.ReadBytes();
            if (sigil.Length != Sigil.Size)
                return false;
            var mark = new Sigil(sigil);
            var beacons = BeaconCodec.Read(ref r, MaxBeacons);

            WebRtcEndpoint? webRtc = null;
            if (version >= 2 && r.ReadByte() is var blockVersion and not 0)
                webRtc = WebRtcCodec.ReadAfterVersion(ref r, blockVersion);

            if (!r.End)
                return false;
            summons = new Summons { Network = network, Kind = kind, Sigil = mark, Beacons = beacons, WebRtc = webRtc };
            return true;
        }
        catch (Exception e) when (e is FormatException or CodexFormatException or ArgumentException)
        {
            return false;
        }
    }
}
