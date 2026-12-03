using System.Net;
using CupriNet.Codex;

namespace CupriNet.Courier;

/// <summary>One direct UDP ICE candidate. TURN relay candidates are not part of this protocol.</summary>
public sealed record CourierCandidate(string Host, ushort Port, uint Priority, string Kind);

/// <summary>
/// The bounded parameters for one data-only WebRTC negotiation. Applications gather ICE before sending;
/// the Courier carries one offer and one answer, with no arbitrary SDP fields or application payload.
/// </summary>
public sealed record CourierDescription(string IceUfrag, string IcePassword, byte[] Fingerprint,
    IReadOnlyList<CourierCandidate> Candidates, uint MaxMessageBytes = 262144)
{
    public override string ToString() => $"CourierDescription ({Candidates.Count} candidates)";
    public const int MaxCandidates = 16;
    public const int MaxEncodedBytes = 8192;

    public byte[] Encode()
    {
        Validate();
        var w = new CodexWriter();
        w.WriteString(IceUfrag);
        w.WriteString(IcePassword);
        w.WriteBytes(Fingerprint);
        w.WriteUInt32(MaxMessageBytes);
        w.WriteVarUInt((ulong)Candidates.Count);
        foreach (var candidate in Candidates)
        {
            w.WriteString(candidate.Host);
            w.WriteVarUInt(candidate.Port);
            w.WriteUInt32(candidate.Priority);
            w.WriteByte(candidate.Kind switch { "host" => 1, "srflx" => 2, "prflx" => 3, _ => 0 });
        }
        return w.ToArray();
    }

    public static CourierDescription Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MaxEncodedBytes)
            throw new CodexFormatException("WebRTC description exceeds the Courier limit.");
        var r = new CodexReader(bytes);
        var ufrag = r.ReadString();
        var password = r.ReadString();
        var fingerprint = r.ReadBytes().ToArray();
        var maximum = r.ReadUInt32();
        var count = r.ReadVarUInt();
        if (count > MaxCandidates)
            throw new CodexFormatException("Too many ICE candidates.");
        var candidates = new List<CourierCandidate>((int)count);
        for (ulong i = 0; i < count; i++)
        {
            var host = r.ReadString();
            var port = r.ReadVarUInt();
            var priority = r.ReadUInt32();
            var kind = r.ReadByte() switch { 1 => "host", 2 => "srflx", 3 => "prflx", _ => "invalid" };
            if (port is 0 or > ushort.MaxValue)
                throw new CodexFormatException("Invalid ICE port.");
            candidates.Add(new(host, (ushort)port, priority, kind));
        }
        if (!r.End)
            throw new CodexFormatException("Trailing Courier description data.");
        var result = new CourierDescription(ufrag, password, fingerprint, candidates, maximum);
        result.Validate();
        return result;
    }

    private void Validate()
    {
        static bool IceText(string? value, int minimum) => value is not null
            && value.Length >= minimum && value.Length <= 256
            && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/');
        if (!IceText(IceUfrag, 4) || !IceText(IcePassword, 22) || Fingerprint is not { Length: 32 }
            || Candidates is null || Candidates.Count is 0 or > MaxCandidates || MaxMessageBytes == 0)
            throw new CodexFormatException("Invalid WebRTC parameters.");
        foreach (var c in Candidates)
        {
            if (c is null || c.Port == 0 || c.Kind is not ("host" or "srflx" or "prflx") || !ValidHost(c.Host))
                throw new CodexFormatException("Invalid direct ICE candidate.");
        }
    }

    private static bool ValidHost(string? host)
    {
        if (host is null || host.Length is 0 or > 253)
            return false;
        if (IPAddress.TryParse(host, out var address))
        {
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            var b = address.GetAddressBytes();
            return !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any)
                && !address.Equals(IPAddress.Broadcast) && !address.IsIPv6Multicast
                && !(b.Length == 4 && b[0] is >= 224 and <= 239);
        }
        // Browsers conceal LAN addresses with mDNS names; the receiving browser resolves them.
        return host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
            && host[..^6].Split('.').All(label => label.Length is > 0 and <= 63
                && char.IsAsciiLetterOrDigit(label[0]) && char.IsAsciiLetterOrDigit(label[^1])
                && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
    }
}
