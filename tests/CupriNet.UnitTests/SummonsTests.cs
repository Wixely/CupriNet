using CupriNet.Abstractions;
using CupriNet.Core;
using CupriNet.Hosting;
using CupriNet.Rites;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// The Summons: the short, unsigned link. A signed link carries a Seal's key and signature and is several
/// kilobytes; this one has to fit in a QR code, and leans on the connection to prove who answers.
/// </summary>
public class SummonsTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    [Fact]
    public void ASummons_RoundTrips_AndFitsAQrCode()
    {
        var suite = CryptoSuites.Secure();
        var identity = NodeIdentity.Generate(suite);
        var summons = new Summons
        {
            Network = new Concordium("example.chat"),
            Sigil = identity.Sigil,
            Beacons =
            [
                new Beacon(EndpointKind.Host, "203.0.113.7", 43820),
                new Beacon(EndpointKind.Mapped, "198.51.100.9", 51000),
                new Beacon(EndpointKind.Onion, "exampleexampleexampleexampleexampleexampleexampleexample.onion", 43820),
            ],
        };

        var uri = summons.ToUri();
        Assert.StartsWith("cuprinet://summon/", uri);
        Assert.True(uri.Length < 400, $"{uri.Length} characters"); // a QR code at ECC M holds 2331 bytes

        Assert.True(Summons.TryParse(uri, out var parsed));
        Assert.Equal(summons.Network, parsed.Network);
        Assert.Equal(summons.Sigil, parsed.Sigil);
        Assert.Equal(summons.Beacons, parsed.Beacons);
    }

    [Fact]
    public void ASignedLink_DoesNotFitAQrCode_WhichIsWhyThereIsAShortOne()
    {
        var suite = CryptoSuites.Secure();
        var link = IntonationUri.ToUri(IntonationMint.Intone(NodeIdentity.Generate(suite), suite,
            new IntonationOptions { Network = new Concordium("example.chat"), Beacons = [new Beacon(EndpointKind.Host, "203.0.113.7", 43820)] }, Now));
        Assert.True(link.Length > 2331, $"{link.Length} characters");
    }

    [Theory]
    [InlineData("")]
    [InlineData("cuprinet://intone/AAAA")]
    [InlineData("cuprinet://summon/")]
    [InlineData("cuprinet://summon/!!!!")]
    [InlineData("cuprinet://summon/AAAA")]
    public void AMalformedSummons_IsRejected(string uri)
    {
        Assert.False(Summons.TryParse(uri, out _));
    }

    [Fact]
    public void ASummons_WithTrailingBytesOrAnUnknownVersion_IsRejected()
    {
        var suite = CryptoSuites.Secure();
        var uri = new Summons { Network = new Concordium("example.chat"), Sigil = NodeIdentity.Generate(suite).Sigil, Beacons = [] }.ToUri();
        var bytes = System.Buffers.Text.Base64Url.DecodeFromChars(uri.AsSpan(Summons.Prefix.Length));

        Assert.False(Summons.TryParse(Summons.Prefix + System.Buffers.Text.Base64Url.EncodeToString([.. bytes, 0]), out _));

        bytes[0] = 9;
        Assert.False(Summons.TryParse(Summons.Prefix + System.Buffers.Text.Base64Url.EncodeToString(bytes), out _));
    }

    [Fact]
    public async Task TwoNodes_PairThroughASummons()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        await using var host = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "example.chat" }, ct);
        await using var joiner = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "example.chat" }, ct);

        Assert.True(Summons.TryParse(host.SummonUri(), out var summons));
        Assert.Equal(host.Identity.Sigil, summons.Sigil);

        var accepting = host.AcceptAsync(ct);
        await using var fromJoiner = await joiner.ConjoinAsync(summons, Now, ct);
        await using var fromHost = await accepting;

        Assert.Equal(host.Identity.Sigil, fromJoiner.PeerSigil);
        Assert.Equal(joiner.Identity.Sigil, fromHost.PeerSigil);
    }

    [Fact]
    public async Task ASummons_ThatNamesAnotherNode_DoesNotConnect()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        await using var host = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "example.chat" }, ct);
        await using var joiner = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "example.chat" }, ct);

        // The right addresses, someone else's Sigil: nothing is signed, so this is all an attacker need change.
        // The node at those addresses cannot answer as that Sigil.
        var altered = host.Summon() with { Sigil = NodeIdentity.Generate(joiner.Suite).Sigil };
        await Assert.ThrowsAsync<CupriNodeException>(async () => await joiner.ConjoinAsync(altered, Now, ct));

        // And a Summons for another network is refused before anything is dialled.
        var elsewhere = host.Summon() with { Network = new Concordium("another.network") };
        await Assert.ThrowsAsync<CupriNodeException>(async () => await joiner.ConjoinAsync(elsewhere, Now, ct));
    }

    private static readonly WebRtcEndpoint Endpoint = new()
    {
        IceUfrag = "cupri7Qx",
        IcePassword = "f3Zr0mT1eVbq8sLwK2nYpA6d",
        FingerprintAlgorithm = "sha-256",
        Fingerprint = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray(),
        Port = 43821,
    };

    [Fact]
    public void ASummons_ForAShrine_CarriesWhatABrowserNeeds_AndStillFitsAQrCode()
    {
        var suite = CryptoSuites.Secure();
        var signet = Signet.Generate(suite);
        var summons = new Summons
        {
            Network = new Concordium("example.chat"),
            Kind = SummonsKind.Shrine,
            Sigil = signet.Sigil,
            Beacons = [new Beacon(EndpointKind.Manual, "203.0.113.7", 0), new Beacon(EndpointKind.Manual, "site.example.org", 43822)],
            WebRtc = Endpoint,
        };

        var uri = summons.ToUri();
        Assert.True(uri.Length < 400, $"{uri.Length} characters");

        Assert.True(Summons.TryParse(uri, out var parsed));
        Assert.Equal(SummonsKind.Shrine, parsed.Kind);
        Assert.Equal(signet.Sigil, parsed.Sigil);
        Assert.Equal(signet.Address, parsed.ShrineAddress);
        Assert.Equal(summons.Beacons, parsed.Beacons);
        Assert.NotNull(parsed.WebRtc);
        Assert.Equal(Endpoint.IceUfrag, parsed.WebRtc.IceUfrag);
        Assert.Equal(Endpoint.IcePassword, parsed.WebRtc.IcePassword);
        Assert.Equal(Endpoint.Fingerprint, parsed.WebRtc.Fingerprint);
        Assert.Equal(Endpoint.Port, parsed.WebRtc.Port);

        // A node's Summons names no site.
        Assert.Null((summons with { Kind = SummonsKind.Node }).ShrineAddress);
    }

    [Fact]
    public void AVersion1Summons_StillReads_AsANodeWithNoEndpoint()
    {
        var sigil = NodeIdentity.Generate(CryptoSuites.Secure()).Sigil;
        var w = new CupriNet.Codex.CodexWriter();
        w.WriteByte(1);
        w.WriteString("example.chat");
        w.WriteBytes(sigil.Span);
        BeaconCodec.Write(w, [new Beacon(EndpointKind.Host, "203.0.113.7", 43820)], Summons.MaxBeacons);

        Assert.True(Summons.TryParse(Summons.Prefix + System.Buffers.Text.Base64Url.EncodeToString(w.ToArray()), out var parsed));
        Assert.Equal(SummonsKind.Node, parsed.Kind);
        Assert.Equal(sigil, parsed.Sigil);
        Assert.Single(parsed.Beacons);
        Assert.Null(parsed.WebRtc);
    }

    [Fact]
    public void ASummons_OfAKindNotKnown_IsRejected()
    {
        var sigil = NodeIdentity.Generate(CryptoSuites.Secure()).Sigil;
        var w = new CupriNet.Codex.CodexWriter();
        w.WriteByte(2);
        w.WriteString("example.chat");
        w.WriteByte(7);
        w.WriteBytes(sigil.Span);
        BeaconCodec.Write(w, [], Summons.MaxBeacons);
        w.WriteByte(0);

        Assert.False(Summons.TryParse(Summons.Prefix + System.Buffers.Text.Base64Url.EncodeToString(w.ToArray()), out _));
    }

    [Fact]
    public void ASummons_SaysWhatIsHosted_InTheApplicationsOwnWords()
    {
        // Not a site: a game lobby. CupriNet has no list of what can be hosted, so the name and the lobby id are
        // the application's, and come back as they went in.
        var lobby = new Summons
        {
            Network = new Concordium("games.example"),
            Kind = SummonsKind.Shrine,
            Sigil = Signet.Generate(CryptoSuites.Secure()).Sigil,
            Beacons = [new Beacon(EndpointKind.Manual, "203.0.113.7", 43822)],
            Service = "lobby/chess",
            Extras = [new SummonsExtra(200, [9, 9, 9]), new SummonsExtra(Summons.FirstApplicationTag, "room 12"u8.ToArray())],
        };

        var uri = lobby.ToUri();
        Assert.True(uri.Length < 400, $"{uri.Length} characters");
        Assert.True(Summons.TryParse(uri, out var parsed));
        Assert.Equal("lobby/chess", parsed.Service);
        Assert.Null(parsed.WebRtc);
        // In ascending order of tag, whatever order they were given in.
        Assert.Equal([Summons.FirstApplicationTag, 200], parsed.Extras.Select(e => e.Tag));
        Assert.Equal("room 12"u8.ToArray(), parsed.Extras[0].Data);
        Assert.Equal(uri, parsed.ToUri());

        // The tags CupriNet reads are set by name, a tag is used once, and a name has a length.
        Assert.Throws<CupriNet.Codex.CodexFormatException>(() => (lobby with { Extras = [new SummonsExtra(1, [])] }).ToUri());
        Assert.Throws<CupriNet.Codex.CodexFormatException>(() => (lobby with { Extras = [new SummonsExtra(130, []), new SummonsExtra(130, [])] }).ToUri());
        Assert.Throws<CupriNet.Codex.CodexFormatException>(() => (lobby with { Service = new string('x', Summons.MaxServiceBytes + 1) }).ToUri());
    }

    [Fact]
    public void ATagNotKnown_IsKept_AndIsNoReasonToRefuseTheLink()
    {
        static string Uri(params (byte Tag, byte[] Data)[] extras)
        {
            var w = new CupriNet.Codex.CodexWriter();
            w.WriteByte(2);
            w.WriteString("example.chat");
            w.WriteByte((byte)SummonsKind.Node);
            w.WriteBytes(new byte[Sigil.Size]);
            BeaconCodec.Write(w, [], Summons.MaxBeacons);
            w.WriteVarUInt((ulong)extras.Length);
            foreach (var (tag, data) in extras)
            {
                w.WriteByte(tag);
                w.WriteBytes(data);
            }

            return Summons.Prefix + System.Buffers.Text.Base64Url.EncodeToString(w.ToArray());
        }

        // Tag 9 is one a later build might define. This one does not know it, and follows the link anyway.
        Assert.True(Summons.TryParse(Uri((2, "irc"u8.ToArray()), (9, [1, 2, 3])), out var parsed));
        Assert.Equal("irc", parsed.Service);
        Assert.Equal(9, Assert.Single(parsed.Extras).Tag);

        // Out of order, twice, not UTF-8, or a WebRTC block with something after it: malformed, and refused.
        Assert.False(Summons.TryParse(Uri((9, []), (2, "irc"u8.ToArray())), out _));
        Assert.False(Summons.TryParse(Uri((9, []), (9, [])), out _));
        Assert.False(Summons.TryParse(Uri((2, [0xFF, 0xFE])), out _));
        Assert.False(Summons.TryParse(Uri((1, [1, 2, 3])), out _));
        Assert.False(Summons.TryParse(Uri((200, new byte[Summons.MaxExtraBytes + 1])), out _));
    }

    [Fact]
    public async Task ANode_LinksToItsDefault_WithoutSayingWhich_AndCanChooseIt()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        await using var host = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "sites.example" }, ct);
        await using var visitor = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "sites.example" }, ct);

        // Nothing hosted: nothing to link to.
        Assert.Throws<InvalidOperationException>(() => host.SummonDefault());

        var alpha = Signet.Generate(host.Suite);
        var beta = Signet.Generate(host.Suite);
        host.HostShrine(alpha, new DelegateOracleHandler(_ => OracleResponse.Text("alpha")));
        host.HostShrine(beta, new DelegateOracleHandler(_ => OracleResponse.Text("beta")));
        host.ListenForPilgrims();

        // Until one is chosen, the default is the first hosted. The link names that Shrine's own address, and
        // says nothing of what it serves unless asked to.
        var first = host.SummonDefault();
        Assert.Equal(SummonsKind.Shrine, first.Kind);
        Assert.Equal(alpha.Sigil, first.Sigil);
        Assert.Null(first.Service);
        Assert.Equal(alpha.Address, host.ShrineAddress);

        host.SetDefaultShrine(beta);
        Assert.Equal(beta.Address, host.ShrineAddress);
        Assert.True(Summons.TryParse(host.SummonDefaultUri(service: "irc"), out var chosen));
        Assert.Equal(beta.Sigil, chosen.Sigil);
        Assert.Equal("irc", chosen.Service);

        await using (var shrine = await visitor.PilgrimageAsync(chosen, ct))
            Assert.Equal("beta", (await shrine.ConsultAsync(OracleRequest.Get("/"), ct)).AsText());

        // Hosting the same Shrine again replaces it and keeps it the default.
        host.HostShrine(beta, new DelegateOracleHandler(_ => OracleResponse.Text("beta, again")));
        Assert.Equal(beta.Sigil, host.SummonDefault().Sigil);

        // Only something this node hosts can be its default.
        Assert.Throws<InvalidOperationException>(() => host.SetDefaultShrine(Signet.Generate(host.Suite)));
    }

    [Fact]
    public async Task ASite_IsVisitedThroughItsSummons_WhichNamesTheSiteAndNotTheNode()
    {
        using var cts = new CancellationTokenSource(Timeout);
        var ct = cts.Token;
        await using var host = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "sites.example" }, ct);
        await using var visitor = await CupriNode.CreateAsync(new CupriNodeOptions { Concordium = "sites.example" }, ct);

        var alpha = Signet.Generate(host.Suite);
        var beta = Signet.Generate(host.Suite);
        host.HostShrine(alpha, new DelegateOracleHandler(_ => OracleResponse.Text("alpha")));
        host.HostShrine(beta, new DelegateOracleHandler(_ => OracleResponse.Text("beta")));

        // Before the node serves Pilgrims over TCP, a site's Summons says so: port 0, and nothing here can follow it.
        var browserOnly = host.Summon(beta);
        Assert.All(browserOnly.Beacons, b => Assert.Equal(0, b.Port));
        await Assert.ThrowsAsync<CupriNodeException>(async () => await visitor.PilgrimageAsync(browserOnly, ct));

        var endpoint = host.ListenForPilgrims();

        // One link per site. Each is read back from its URL, as a scanner would have it.
        Assert.True(Summons.TryParse(host.SummonUri(beta), out var summons));
        Assert.Equal(SummonsKind.Shrine, summons.Kind);
        Assert.Equal(beta.Sigil, summons.Sigil);
        Assert.NotEqual(host.Identity.Sigil, summons.Sigil);
        Assert.All(summons.Beacons, b => Assert.Equal(endpoint.Port, b.Port));

        await using (var shrine = await visitor.PilgrimageAsync(summons, ct))
            Assert.Equal("beta", (await shrine.ConsultAsync(OracleRequest.Get("/"), ct)).AsText());

        // The same addresses under another site's address: this host cannot answer as a site it does not hold.
        var altered = summons with { Sigil = Signet.Generate(host.Suite).Sigil };
        await Assert.ThrowsAsync<CupriNodeException>(async () => await visitor.PilgrimageAsync(altered, ct));

        // A site's link does not pair, and a node's link does not visit.
        await Assert.ThrowsAsync<CupriNodeException>(async () => await visitor.ConjoinAsync(summons, Now, ct));
        await Assert.ThrowsAsync<CupriNodeException>(async () => await visitor.PilgrimageAsync(host.Summon(), ct));

        // And a site this node does not host has no link here.
        Assert.Throws<InvalidOperationException>(() => host.Summon(Signet.Generate(host.Suite)));
    }
}
