using System.Buffers.Text;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Arcanum;
using CupriNet.Codex;
using CupriNet.Core;
using CupriNet.Marks;

namespace CupriNet.Courier;

/// <summary>A purpose-bound, signed advertisement for a public Courier endpoint.</summary>
public sealed record CourierBrokerLink(Intonation Endpoint, byte[] Signature, string[]? StunServers = null)
{
    public override string ToString() => "CourierBrokerLink";
    public const string Prefix = "cuprinet://courier/";
    private const string Document = "courier/broker-link";
    public IReadOnlyList<string> DiscoveryServers => StunServers ?? [];
    public static CourierBrokerLink Create(Intonation endpoint, NodeIdentity broker, ICryptoSuite suite, string[]? stunServers = null)
    {
        if (endpoint.InviterSigil != broker.Sigil || endpoint.WebRtc is null)
            throw new ArgumentException("The Courier endpoint must belong to this broker and support WebRTC.");
        var draft = new CourierBrokerLink(endpoint, [], stunServers is null ? [] : (string[])stunServers.Clone());
        draft.ValidateDiscovery();
        return draft with { Signature = suite.CreateSigner(broker.Seal.PrivateKey).Sign(LinkEncoding.Signed(Document, draft.Body())) };
    }

    public string ToUri() => LinkEncoding.Uri(Prefix, Body(), Signature);

    public void Validate(Concordium network, ICryptoSuite suite, DateTimeOffset now)
    {
        ValidateDiscovery();
        var endpoint = IntonationValidator.ValidateDocument(IntonationCodec.Encode(Endpoint), network, suite, now);
        if (!endpoint.IsValid || Endpoint.WebRtc is null || Endpoint.Beacons.Count == 0
            || Endpoint.Beacons.Any(b => b.Kind == EndpointKind.Onion || Uri.CheckHostName(b.Host) == UriHostNameType.Unknown)
            || Endpoint.Shrine is not null || Endpoint.Litany.Count != 0 || Endpoint.RelayRoutes.Count != 0
            || !LinkEncoding.ValidTimes(Endpoint.IssuedAtUnix, Endpoint.SeveranceUnix, now)
            || !suite.Verifier.Verify(LinkEncoding.Signed(Document, Body()), Signature, Endpoint.InviterSealPublicKey))
            throw new CodexFormatException("Courier broker link is invalid, expired or belongs to another network.");
    }

    public static CourierBrokerLink Parse(string uri)
    {
        var (body, signature) = LinkEncoding.Parse(uri, Prefix);
        var r = LinkEncoding.Reader(body);
        var (endpoint, _) = IntonationCodec.Decode(r.ReadBytes());
        var count = r.ReadVarUInt();
        if (count > 4) throw new CodexFormatException("Too many address-discovery servers.");
        var servers = new string[(int)count];
        for (var i = 0; i < servers.Length; i++) servers[i] = r.ReadString();
        if (!r.End) throw new CodexFormatException("Trailing broker-link fields.");
        return new(endpoint, signature, servers);
    }

    private byte[] Body()
    {
        var w = LinkEncoding.Writer();
        w.WriteBytes(IntonationCodec.Encode(Endpoint));
        w.WriteVarUInt((ulong)DiscoveryServers.Count);
        foreach (var server in DiscoveryServers) w.WriteString(server);
        return w.ToArray();
    }

    private void ValidateDiscovery()
    {
        if (DiscoveryServers.Count > 4 || DiscoveryServers.Any(s => s is null || s.Length > 256
            || !System.Text.RegularExpressions.Regex.IsMatch(s, @"\Astun:(?:[a-zA-Z0-9][a-zA-Z0-9.-]*|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?\z")
            || !ValidDiscoveryPort(s)))
            throw new CodexFormatException("Only explicit STUN discovery endpoints are supported.");
    }

    private static bool ValidDiscoveryPort(string server)
    {
        var host = server.AsSpan(5);
        var separator = host.LastIndexOf(':');
        if (separator < 0 || (host[0] == '[' && separator < host.IndexOf(']'))) return true;
        return int.TryParse(host[(separator + 1)..], out var port) && port is >= 1 and <= 65535;
    }
}

/// <summary>
/// Private, expiring invitation binding a direct peer identity, broker route and channel secret.
/// Share it out of band. It must never be submitted to the broker or placed in a server-side URL query.
/// </summary>
public sealed record CourierInvitation(byte[] PeerPublicKey, CourierBrokerLink Broker, byte[] Handle,
    string ChannelCode, long IssuedAtUnix, long ExpiresAtUnix, byte[] Signature)
{
    public override string ToString() => "CourierInvitation (private)";
    public const string Prefix = "cuprinet://meet/";
    private const string Document = "courier/invitation";
    public Sigil PeerSigil => Sigil.FromSealPublicKey(PeerPublicKey);
    public Concordium Network => Broker.Endpoint.Network;

    public static CourierInvitation Create(NodeIdentity peer, CourierBrokerLink broker, byte[] handle, Watchword channel,
        TimeSpan lifetime, DateTimeOffset now, ICryptoSuite suite)
    {
        broker.Validate(broker.Endpoint.Network, suite, now);
        var draft = new CourierInvitation(peer.PublicKey.ToArray(), broker, (byte[])handle.Clone(), channel.ToString(),
            now.ToUnixTimeSeconds(), Math.Min(now.Add(lifetime).ToUnixTimeSeconds(), broker.Endpoint.SeveranceUnix), []);
        draft.CheckShape(now);
        return draft with { Signature = suite.CreateSigner(peer.Seal.PrivateKey).Sign(LinkEncoding.Signed(Document, draft.Body())) };
    }

    public string ToUri() => LinkEncoding.Uri(Prefix, Body(), Signature);

    public Watchword Validate(Concordium network, ICryptoSuite suite, DateTimeOffset now)
    {
        CheckShape(now);
        Broker.Validate(network, suite, now);
        if (!suite.Verifier.Verify(LinkEncoding.Signed(Document, Body()), Signature, PeerPublicKey))
            throw new CodexFormatException("The peer invitation signature is invalid.");
        Watchword.TryParse(ChannelCode, out var channel);
        return channel!;
    }

    public static CourierInvitation Parse(string uri)
    {
        var (body, signature) = LinkEncoding.Parse(uri, Prefix);
        var r = LinkEncoding.Reader(body);
        var key = r.ReadBytes().ToArray();
        var broker = CourierBrokerLink.Parse(CourierBrokerLink.Prefix + Base64Url.EncodeToString(r.ReadBytes()));
        var handle = r.ReadBytes().ToArray();
        var code = r.ReadString();
        var issuedWire = r.ReadUInt64();
        var expiryWire = r.ReadUInt64();
        if (issuedWire > long.MaxValue || expiryWire > long.MaxValue)
            throw new CodexFormatException("Invalid invitation timestamps.");
        var issued = (long)issuedWire;
        var expiry = (long)expiryWire;
        if (!r.End) throw new CodexFormatException("Trailing invitation fields.");
        return new(key, broker, handle, code, issued, expiry, signature);
    }

    private byte[] Body()
    {
        var w = LinkEncoding.Writer();
        w.WriteBytes(PeerPublicKey);
        w.WriteBytes(Base64Url.DecodeFromChars(Broker.ToUri().AsSpan(CourierBrokerLink.Prefix.Length)));
        w.WriteBytes(Handle);
        w.WriteString(ChannelCode);
        w.WriteUInt64(checked((ulong)IssuedAtUnix));
        w.WriteUInt64(checked((ulong)ExpiresAtUnix));
        return w.ToArray();
    }

    private void CheckShape(DateTimeOffset now)
    {
        if (PeerPublicKey is not { Length: > 0 and <= SealLimits.MaxPublicKeyBytes } || Handle is not { Length: CourierProtocol.HandleSize }
            || ChannelCode.Length > 512 || !Watchword.TryParse(ChannelCode, out _)
            || !LinkEncoding.ValidTimes(IssuedAtUnix, ExpiresAtUnix, now)
            || ExpiresAtUnix > Broker.Endpoint.SeveranceUnix)
            throw new CodexFormatException("Peer invitation is malformed or expired.");
    }
}

internal static class LinkEncoding
{
    private const int MaxUriChars = 32768;
    public static bool ValidTimes(long issued, long expiry, DateTimeOffset now)
        => issued >= 0 && issued <= now.ToUnixTimeSeconds() + 120 && expiry > now.ToUnixTimeSeconds()
            && expiry > issued && expiry - issued <= 86400;

    /// <summary>A link body begins with its version; the rest is the document's own fields.</summary>
    public static CodexWriter Writer()
    {
        var w = new CodexWriter();
        w.WriteByte(checked((byte)CupriMarks.Supported(CupriMarks.CourierLinks).Max));
        return w;
    }

    public static CodexReader Reader(ReadOnlySpan<byte> body)
    {
        var r = new CodexReader(body);
        if (!CupriMarks.Accepts(CupriMarks.CourierLinks, r.ReadByte()))
            throw new CodexFormatException("Unsupported Courier link version.");
        return r;
    }

    /// <summary>
    /// What a Seal signs for a link: <c>cuprinet/&lt;document&gt;/v&lt;version&gt; ‖ 0x00 ‖ body</c>, as every signed
    /// document does. The label names the kind of link, so a broker link is never valid as an invitation.
    /// </summary>
    public static byte[] Signed(string document, byte[] body)
        => SealDomain.Input(SealDomain.Label(document, body[0]), body);

    public static string Uri(string prefix, byte[] body, byte[] signature)
    {
        var w = new CodexWriter();
        w.WriteBytes(body); w.WriteBytes(signature);
        var uri = prefix + Base64Url.EncodeToString(w.ToArray());
        if (uri.Length > MaxUriChars) throw new CodexFormatException("Courier link is too large.");
        return uri;
    }

    public static (byte[] Body, byte[] Signature) Parse(string uri, string prefix)
    {
        if (uri is null || uri.Length > MaxUriChars || !uri.StartsWith(prefix, StringComparison.Ordinal))
            throw new CodexFormatException("Invalid Courier link.");
        byte[] wire;
        try { wire = Base64Url.DecodeFromChars(uri.AsSpan(prefix.Length)); }
        catch (FormatException) { throw new CodexFormatException("Invalid Courier link encoding."); }
        var r = new CodexReader(wire);
        var body = r.ReadBytes().ToArray();
        var signature = r.ReadBytes().ToArray();
        if (signature.Length is 0 or > SealLimits.MaxSignatureBytes || !r.End) throw new CodexFormatException("Invalid Courier signature envelope.");
        return (body, signature);
    }
}
