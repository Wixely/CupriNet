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

    /// <summary>
    /// A Shrine, by its Signet's Sigil (its <c>cupri1…</c> address). Following the Summons visits it. A Shrine is
    /// anything hosted under a key of its own, not only a site: what it serves is the application's business, and
    /// <see cref="Summons.Service"/> is where a link says so.
    /// </summary>
    Shrine = 1,
}

/// <summary>
/// One tagged field of a <see cref="Summons"/> that this build does not interpret. Tags from
/// <see cref="Summons.FirstApplicationTag"/> up belong to applications; the ones below are CupriNet's, and one
/// seen here is from a newer build.
/// </summary>
public sealed record SummonsExtra(byte Tag, byte[] Data);

/// <summary>
/// A short link: which node or hosted thing, on which network, and where to find it. It is the link for anything too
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

    /// <summary>The most tagged fields a Summons carries after its addresses, known and unknown together.</summary>
    public const int MaxExtras = 8;

    /// <summary>The most bytes one tagged field holds.</summary>
    public const int MaxExtraBytes = 512;

    /// <summary>The most bytes of UTF-8 in <see cref="Service"/>.</summary>
    public const int MaxServiceBytes = 64;

    /// <summary>The first tag that belongs to applications. CupriNet defines none from here up, and never will.</summary>
    public const byte FirstApplicationTag = 128;

    private const byte WebRtcTag = 1;
    private const byte ServiceTag = 2;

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

    /// <summary>
    /// The application's own name for what is hosted there — <c>irc</c>, <c>lobby/chess</c>, anything — or null.
    /// CupriNet keeps no list of these and never reads one: it is for the application that follows the link to
    /// know whether the link is its to open, and what to speak once connected. It is not signed, and it is not
    /// authentication; whatever answers still has to be the Seal the link names.
    /// </summary>
    public string? Service { get; init; }

    /// <summary>
    /// Tagged fields this build does not interpret, in ascending order of tag, each tag at most once. An
    /// application puts its own here under tags from <see cref="FirstApplicationTag"/> up: a lobby id, a room, a
    /// path. They are carried through untouched.
    /// </summary>
    public IReadOnlyList<SummonsExtra> Extras { get; init; } = [];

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

        // Everything past the addresses is a tagged field, so that a reader skips what it does not know and a new
        // one never needs a new version.
        var extras = new List<SummonsExtra>(Extras);
        if (extras.Any(e => e.Tag is WebRtcTag or ServiceTag))
            throw new CodexFormatException("Tags 1 and 2 are the WebRTC endpoint and the service; set those properties instead.");
        if (WebRtc is not null)
        {
            var block = new CodexWriter();
            WebRtcCodec.Write(block, WebRtc);
            extras.Add(new SummonsExtra(WebRtcTag, block.ToArray()));
        }
        if (Service is not null)
            extras.Add(new SummonsExtra(ServiceTag, System.Text.Encoding.UTF8.GetBytes(Service)));
        extras.Sort((a, b) => a.Tag.CompareTo(b.Tag));

        if (extras.Count > MaxExtras)
            throw new CodexFormatException($"A Summons carries at most {MaxExtras} tagged fields.");
        w.WriteVarUInt((ulong)extras.Count);
        for (var i = 0; i < extras.Count; i++)
        {
            if (i > 0 && extras[i].Tag == extras[i - 1].Tag)
                throw new CodexFormatException($"Tag {extras[i].Tag} appears twice.");
            var limit = extras[i].Tag == ServiceTag ? MaxServiceBytes : MaxExtraBytes;
            if (extras[i].Data.Length > limit)
                throw new CodexFormatException($"Tag {extras[i].Tag} holds {extras[i].Data.Length} bytes, more than the {limit} allowed.");
            w.WriteByte(extras[i].Tag);
            w.WriteBytes(extras[i].Data);
        }

        var uri = Prefix + Base64Url.EncodeToString(w.ToArray());
        if (uri.Length > MaxUriLength)
            throw new CodexFormatException($"This Summons is {uri.Length} characters, more than the {MaxUriLength} a reader accepts.");
        return uri;
    }

    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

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

            // v1 named a node and nothing else: no kind, no tagged fields.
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
            string? service = null;
            var extras = new List<SummonsExtra>();
            if (version >= 2)
            {
                var count = r.ReadVarUInt();
                if (count > MaxExtras)
                    return false;
                var last = -1;
                for (var i = 0UL; i < count; i++)
                {
                    // Ascending and so never twice: one way to write a Summons, and no doubt which of two wins.
                    var tag = r.ReadByte();
                    if (tag <= last)
                        return false;
                    last = tag;

                    var data = r.ReadBytes();
                    if (data.Length > (tag == ServiceTag ? MaxServiceBytes : MaxExtraBytes))
                        return false;

                    switch (tag)
                    {
                        case WebRtcTag:
                            var block = new CodexReader(data);
                            webRtc = WebRtcCodec.Read(ref block);
                            if (!block.End)
                                return false;
                            break;
                        case ServiceTag:
                            service = StrictUtf8.GetString(data);
                            break;
                        default:
                            // Not ours to read, or not yet: kept, and never a reason to refuse the link.
                            extras.Add(new SummonsExtra(tag, data.ToArray()));
                            break;
                    }
                }
            }

            if (!r.End)
                return false;
            summons = new Summons
            {
                Network = network, Kind = kind, Sigil = mark, Beacons = beacons, WebRtc = webRtc, Service = service, Extras = extras,
            };
            return true;
        }
        catch (Exception e) when (e is FormatException or CodexFormatException or ArgumentException)
        {
            return false;
        }
    }
}
