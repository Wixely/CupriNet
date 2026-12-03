using CupriNet.Abstractions;
using CupriNet.Core;
using CupriNet.Hosting;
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
}
