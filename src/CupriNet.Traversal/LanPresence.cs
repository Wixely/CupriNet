using CupriNet.Abstractions;
using CupriNet.Codex;
using CupriNet.Marks;

namespace CupriNet.Traversal;

/// <summary>
/// A presence announcement broadcast on the local network so peers can discover each other with no Intonation. It
/// names the node by its Sigil, with its network and listen port; the observed source address (from the datagram)
/// supplies the reachable IP.
///
/// <para>It is not signed. A Seal's key and signature would make it several kilobytes, a broadcast no network
/// carries in one packet, and the signature bought little: whoever dials a discovered peer pins its Sigil in the
/// Conjunction, so an announcement that lies about who is at an address finds nobody there to answer as them. What
/// a forged announcement can do is waste a dial, which a replayed signed one could do as well.</para>
/// </summary>
public sealed record LanPresence
{
    public required byte Version { get; init; }
    public required Concordium Network { get; init; }
    public required Sigil Sigil { get; init; }
    public required int ListenPort { get; init; }
    public required long IssuedAtUnix { get; init; }

    /// <summary>An announcement for this node, stamped with the version this build speaks.</summary>
    public static LanPresence Create(Sigil sigil, Concordium network, int listenPort, DateTimeOffset now) => new()
    {
        Version = LanPresenceCodec.CurrentVersion,
        Network = network,
        Sigil = sigil,
        ListenPort = listenPort,
        IssuedAtUnix = now.ToUnixTimeSeconds(),
    };
}

/// <summary>Canonical serialization for <see cref="LanPresence"/>: one datagram, well under any link's packet size.</summary>
public static class LanPresenceCodec
{
    public static readonly byte CurrentVersion = checked((byte)CupriMarks.Supported(CupriMarks.LanPresence).Max);

    public static byte[] Encode(LanPresence presence)
    {
        ArgumentNullException.ThrowIfNull(presence);
        var w = new CodexWriter();
        w.WriteByte(presence.Version);
        w.WriteString(presence.Network.Value);
        w.WriteBytes(presence.Sigil.Span);
        w.WriteVarUInt((ulong)(uint)presence.ListenPort);
        w.WriteUInt64((ulong)presence.IssuedAtUnix);
        return w.ToArray();
    }

    public static LanPresence Decode(ReadOnlySpan<byte> datagram)
    {
        var r = new CodexReader(datagram);
        var version = r.ReadByte();
        var network = new Concordium(r.ReadString());
        var sigil = r.ReadBytes();
        if (sigil.Length != Sigil.Size)
            throw new CodexFormatException("Invalid Sigil length.");
        var mark = new Sigil(sigil);
        var listenPort = r.ReadVarUInt();
        if (listenPort is 0 or > ushort.MaxValue)
            throw new CodexFormatException("Invalid listen port.");
        var issuedAt = (long)r.ReadUInt64();
        return new LanPresence
        {
            Version = version,
            Network = network,
            Sigil = mark,
            ListenPort = (int)listenPort,
            IssuedAtUnix = issuedAt,
        };
    }
}
