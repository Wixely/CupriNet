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
    public void Supported_ForConjunction_IsVersionsTwoAndThree_WithVersionOneBuried()
    {
        var supported = CupriMarks.Supported(CupriMarks.Conjunction);
        Assert.Equal(2, (int)supported.Min); // v1 is buried, so it is not even advertised
        Assert.Equal(3, (int)supported.Max);
    }

    [Fact]
    public void Negotiate_RefusesTheClassicalConjunction_UnlessBridged()
    {
        var classical = OrdinalRange.Create(2, 2);
        var now = DateTimeOffset.UtcNow;

        // v3 is a security bump: left to the catalogue, a peer limited to v2 is below the floor.
        var strict = CupriMarks.Negotiate(CupriMarks.Conjunction, classical);
        Assert.False(strict.Accepted);
        Assert.Equal(RejectReason.BelowFloor, strict.Reason);
        Assert.False(CupriMarks.Negotiate(CupriMarks.Conjunction, classical, ConjunctionPolicy.PostQuantumOnly, now).Accepted);

        // The bridge lowers the floor to 2, for as long as it lasts.
        var bridged = CupriMarks.Negotiate(CupriMarks.Conjunction, classical, ConjunctionPolicy.Bridged, now);
        Assert.True(bridged.Accepted);
        Assert.Equal(2, (int)bridged.SelectedOrdinal);
        Assert.False(CupriMarks.Negotiate(CupriMarks.Conjunction, classical, ConjunctionPolicy.BridgedUntil(now.AddHours(-1)), now).Accepted);

        // A peer that speaks both, or only v3, pairs on v3 whatever the policy.
        Assert.Equal(3, (int)CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(2, 3)).SelectedOrdinal);
        Assert.Equal(3, (int)CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(3, 3), ConjunctionPolicy.Bridged, now).SelectedOrdinal);
    }

    [Fact]
    public void Negotiate_WithNewerPeer_SelectsHighestBothSpeak()
    {
        // A future peer advertising [3..5] still pairs with us on the shared version (3) — no flag-day partition.
        var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(3, 5));
        Assert.True(result.Accepted);
        Assert.Equal(3, (int)result.SelectedOrdinal);
    }

    [Fact]
    public void Negotiate_WithAPeerOnTheBuriedVersion_RejectsItAsTooOld()
    {
        // v2 was a security bump and v1 is buried: a v1-only peer is refused with a reason, never paired down.
        var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(1, 1));
        Assert.False(result.Accepted);
        Assert.Equal(RejectReason.PeerTooOld, result.Reason);
        Assert.Equal(2, (int)CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(1, 2), ConjunctionPolicy.Bridged, DateTimeOffset.UtcNow).SelectedOrdinal);

        // No bridge reaches a buried version: the override floor cannot go below it.
        Assert.False(CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(1, 1), ConjunctionPolicy.Bridged, DateTimeOffset.UtcNow).Accepted);
    }

    [Fact]
    public void Negotiate_WithNoSharedVersion_Rejects()
    {
        // A peer that dropped v3 and only speaks [4..6] shares nothing with us: rejected, not silently paired.
        var result = CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(4, 6));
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
