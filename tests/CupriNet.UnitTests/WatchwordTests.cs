using CupriNet.Arcanum;
using Xunit;

namespace CupriNet.UnitTests;

public class WatchwordTests
{
    [Fact]
    public void Generate_ThenParse_RoundTrips()
    {
        var watchword = Watchword.Generate("Dungeons&Dragons");
        Assert.True(watchword.Obscuration.Length >= Watchword.MinObscurationBytes);

        var code = watchword.ToString();
        Assert.StartsWith("Dungeons&Dragons#", code);

        Assert.True(Watchword.TryParse(code, out var parsed));
        Assert.Equal(watchword.Appellation, parsed.Appellation);
        Assert.Equal(watchword.Obscuration, parsed.Obscuration);
    }

    [Theory]
    [InlineData("")]
    [InlineData("noseparator")]
    [InlineData("#onlysalt")]                 // empty name
    [InlineData("nameonly#")]                 // empty salt
    [InlineData("a#b#c")]                      // more than one separator
    [InlineData("name#short")]                 // salt decodes but < 16 bytes
    public void TryParse_RejectsMalformed(string code)
    {
        Assert.False(Watchword.TryParse(code, out _));
    }

    [Fact]
    public void Generate_RejectsNameWithSeparator()
    {
        Assert.Throws<ArgumentException>(() => Watchword.Generate("bad#name"));
    }

    [Fact]
    public void DistinctGenerations_HaveDistinctObscurations()
    {
        var a = Watchword.Generate("General");
        var b = Watchword.Generate("General");
        Assert.NotEqual(a.Obscuration, b.Obscuration);
        Assert.NotEqual(a.ToString(), b.ToString());
    }

    [Fact]
    public void AWatchwordWithNoMark_IsArgon2id()
    {
        var generated = Watchword.Generate("lobby");
        Assert.Equal(WatchwordHardener.Argon2id, generated.Hardener);
        Assert.DoesNotContain('.', generated.ToString());

        Assert.True(Watchword.TryParse("lobby#AAAAAAAAAAAAAAAAAAAAAA", out var parsed));
        Assert.Equal(WatchwordHardener.Argon2id, parsed.Hardener);
    }

    [Fact]
    public void TheHardenerMark_RoundTrips()
    {
        var generated = Watchword.Generate("lobby", hardener: WatchwordHardener.Pbkdf2);
        var code = generated.ToString();
        Assert.StartsWith("lobby#2.", code);

        Assert.True(Watchword.TryParse(code, out var parsed));
        Assert.Equal(WatchwordHardener.Pbkdf2, parsed.Hardener);
        Assert.Equal(generated.Obscuration, parsed.Obscuration);
        Assert.Equal(code, parsed.ToString());

        // A dot in the name is part of the name.
        Assert.True(Watchword.TryParse("my.channel#2.AAAAAAAAAAAAAAAAAAAAAA", out var dotted));
        Assert.Equal("my.channel", dotted.Appellation);
        Assert.Equal(WatchwordHardener.Pbkdf2, dotted.Hardener);
    }

    [Theory]
    [InlineData("lobby#1.AAAAAAAAAAAAAAAAAAAAAA")]   // the default has one spelling: no mark
    [InlineData("lobby#02.AAAAAAAAAAAAAAAAAAAAAA")]  // no leading zero
    [InlineData("lobby#3.AAAAAAAAAAAAAAAAAAAAAA")]   // a hardener this build does not have
    [InlineData("lobby#0.AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lobby#.AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lobby#2.")]
    [InlineData("lobby#2.2.AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lobby#x.AAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("lobby#2000.AAAAAAAAAAAAAAAAAAAAAA")]
    public void AMalformedHardenerMark_IsRejected(string code)
    {
        Assert.False(Watchword.TryParse(code, out _));
    }

    [Fact]
    public void Generate_RefusesAnUnknownHardener()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Watchword.Generate("lobby", hardener: (WatchwordHardener)9));
    }
}
