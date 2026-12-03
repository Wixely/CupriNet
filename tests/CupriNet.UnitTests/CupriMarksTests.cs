using CupriMark;
using CupriNet.Marks;
using Xunit;

namespace CupriNet.UnitTests;

public class CupriMarksTests
{
    [Fact]
    public void Catalogue_HasConjunctionComponent_WithAStableId()
    {
        Assert.NotNull(CupriMarks.Catalogue.Component(CupriMarks.Conjunction));
        Assert.Equal(32, CupriMarks.Catalogue.Id.Length); // SHA-256 catalogue identity
    }

    [Fact]
    public void Supported_ForConjunction_IsVersionFour_WithTheEarlierOnesBuried()
    {
        var supported = CupriMarks.Supported(CupriMarks.Conjunction);
        Assert.Equal(4, (int)supported.Min); // v1 to v3 are buried, so they are not even advertised
        Assert.Equal(4, (int)supported.Max);
    }

    [Fact]
    public void Negotiate_WithMatchingPeer_AcceptsVersionFour()
    {
        var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(4, 4));
        Assert.True(result.Accepted);
        Assert.Equal(4, (int)result.SelectedOrdinal);
    }

    [Fact]
    public void Negotiate_WithNewerPeer_SelectsHighestBothSpeak()
    {
        // A future peer advertising [4..6] still pairs with us on the shared version (4) — no flag-day partition.
        var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(4, 6));
        Assert.True(result.Accepted);
        Assert.Equal(4, (int)result.SelectedOrdinal);
    }

    [Fact]
    public void Negotiate_WithAPeerOnABuriedVersion_RejectsItAsTooOld()
    {
        // v4 was a security bump and everything before it is buried: such a peer is refused with a reason.
        foreach (var buried in new ushort[] { 1, 2, 3 })
        {
            var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(buried, buried));
            Assert.False(result.Accepted);
            Assert.Equal(RejectReason.PeerTooOld, result.Reason);
        }

        Assert.Equal(4, (int)CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(1, 4)).SelectedOrdinal);
    }

    [Fact]
    public void Negotiate_WithNoSharedVersion_Rejects()
    {
        // A peer that dropped v4 and only speaks [5..7] shares nothing with us: rejected, not silently paired.
        var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(5, 7));
        Assert.False(result.Accepted);
    }

    [Fact]
    public void Consecration_SupportedIsVersionThree_AndNegotiates()
    {
        var supported = CupriMarks.Supported(CupriMarks.Consecration);
        Assert.Equal(3, (int)supported.Min); // v1 and v2 are buried
        Assert.Equal(3, (int)supported.Max);

        var shared = CupriMarks.Negotiate(CupriMarks.Consecration, OrdinalRange.Create(1, 4));
        Assert.True(shared.Accepted);
        Assert.Equal(3, (int)shared.SelectedOrdinal);

        var retired = CupriMarks.Negotiate(CupriMarks.Consecration, OrdinalRange.Create(2, 2));
        Assert.False(retired.Accepted);
        Assert.Equal(RejectReason.PeerTooOld, retired.Reason);

        var none = CupriMarks.Negotiate(CupriMarks.Consecration, OrdinalRange.Create(4, 6));
        Assert.False(none.Accepted);
    }

    [Fact]
    public void Decree_AcceptsSupportedVersion_RejectsUnknownOrZero()
    {
        Assert.Equal(2, (int)CupriMarks.Supported(CupriMarks.Decree).Max);
        Assert.True(CupriMarks.Accepts(CupriMarks.Decree, 2));   // current
        Assert.False(CupriMarks.Accepts(CupriMarks.Decree, 1));  // buried — its signature named no document type
        Assert.False(CupriMarks.Accepts(CupriMarks.Decree, 3));  // too new — not in our catalogue
        Assert.False(CupriMarks.Accepts(CupriMarks.Decree, 0));  // not a real version
    }

    [Fact]
    public void Intonation_AcceptsSupportedVersion_RejectsUnknown()
    {
        Assert.Equal(2, (int)CupriMarks.Supported(CupriMarks.Intonation).Max);
        Assert.True(CupriMarks.Accepts(CupriMarks.Intonation, 2));
        Assert.False(CupriMarks.Accepts(CupriMarks.Intonation, 1)); // buried — its signature named no document type
        Assert.False(CupriMarks.Accepts(CupriMarks.Intonation, 3));
    }

    [Fact]
    public void Ownership_Components_AcceptV1_RejectUnknown()
    {
        foreach (var component in new[] { CupriMarks.ChannelDescriptor, CupriMarks.Investiture })
        {
            Assert.Equal(2, (int)CupriMarks.Supported(component).Max);
            Assert.True(CupriMarks.Accepts(component, 2));
            Assert.False(CupriMarks.Accepts(component, 1)); // buried — its signature named no document type
            Assert.False(CupriMarks.Accepts(component, 3));
        }
    }

    [Fact]
    public void LowValueComponents_AcceptV1_RejectUnknown()
    {
        // The remaining "low-value" version points now routed through CupriMark (Toll, KnownPeer).
        foreach (var component in new[] { CupriMarks.Toll, CupriMarks.KnownPeer })
        {
            Assert.NotNull(CupriMarks.Catalogue.Component(component));
            Assert.Equal(1, (int)CupriMarks.Supported(component).Max);
            Assert.True(CupriMarks.Accepts(component, 1));
            Assert.False(CupriMarks.Accepts(component, 2));  // too new — not in our catalogue
            Assert.False(CupriMarks.Accepts(component, 0));  // not a real version
        }
    }

    [Fact]
    public void LanPresence_AcceptsTheLabelledVersion_AndNoOther()
    {
        Assert.Equal(2, (int)CupriMarks.Supported(CupriMarks.LanPresence).Max);
        Assert.True(CupriMarks.Accepts(CupriMarks.LanPresence, 2));
        Assert.False(CupriMarks.Accepts(CupriMarks.LanPresence, 1)); // buried — its signature named no document type
        Assert.False(CupriMarks.Accepts(CupriMarks.LanPresence, 3));
    }

    [Fact]
    public void WebRtcEndpoint_Component_AcceptV1_RejectUnknown()
    {
        Assert.NotNull(CupriMarks.Catalogue.Component(CupriMarks.WebRtcEndpoint));
        Assert.Equal(1, (int)CupriMarks.Supported(CupriMarks.WebRtcEndpoint).Max);
        Assert.True(CupriMarks.Accepts(CupriMarks.WebRtcEndpoint, 1));
        Assert.False(CupriMarks.Accepts(CupriMarks.WebRtcEndpoint, 2));
        Assert.False(CupriMarks.Accepts(CupriMarks.WebRtcEndpoint, 0));
    }

    [Fact]
    public void UnknownComponent_Throws()
    {
        Assert.Throws<ArgumentException>(() => CupriMarks.Supported("not-a-component"));
    }
}
