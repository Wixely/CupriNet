using CupriNet.Conjunction;
using CupriNet.Core;
using CupriNet.Courier;

namespace CupriNet.Hosting;

/// <summary>
/// Courier wiring. A Courier session is a session kind (<see cref="OverlayControl.KindCourier"/>) on the node's
/// ordinary endpoints, served like a Ferryman one: a caller completes the Conjunction with a throwaway identity,
/// declares the kind, and is handed to the <see cref="CourierBroker"/>. There is no separate socket.
/// </summary>
public sealed partial class CupriNode
{
    private CourierBroker? _courierBroker;

    private void StartCourier()
    {
        // Coordination is a clearnet metadata service: its callers' addresses are what it works with.
        if (_options.EnableCourier && _options.Mode != ReachabilityMode.TorOnly)
            _courierBroker = new(_options.CourierOptions);
    }

    /// <summary>
    /// Hands a session that declared <see cref="OverlayControl.KindCourier"/> to the broker, off the caller's thread.
    /// Dropped when this node does not coordinate.
    /// </summary>
    private async ValueTask ServeCourierAsync(NoiseVessel vessel)
    {
        if (_courierBroker is not { } broker)
        {
            await vessel.DisposeAsync().ConfigureAwait(false);
            return;
        }

        _ = Task.Run(() => broker.ServeAsync(vessel, Suite, _lifetime.Token));
    }

    /// <summary>
    /// Mints a signed link to this node as a Courier coordinator. Consumers use CourierClient, rather than a
    /// Shrine or overlay pairing, on this link. It advertises no hosted Shrine or ordinary peer referrals.
    /// Use IntoneCourierLink when sharing so the signature also binds the endpoint's Courier purpose.
    /// </summary>
    public Intonation IntoneCourier(TimeSpan lifetime, DateTimeOffset now)
    {
        EnsureClearnetPermitted("advertise a browser coordination endpoint");
        if (_courierBroker is null) throw new InvalidOperationException("Courier is not enabled on this node.");
        if (_webRtc is null) throw new InvalidOperationException("A Courier link advertises a WebRTC endpoint, and this node has none.");
        return IntonationMint.Intone(Identity, Suite, new IntonationOptions
        {
            Network = Network,
            Beacons = RemoteFacingBeacons(SelfBeacons()).Where(b => b.Kind != EndpointKind.Onion).ToArray(),
            WebRtc = _webRtc.Parameters,
            Lifetime = lifetime,
            Moniker = _options.Moniker,
        }, now);
    }

    /// <summary>Mints a purpose-bound Courier advertisement for sharing with browser clients.</summary>
    public CourierBrokerLink IntoneCourierLink(TimeSpan lifetime, DateTimeOffset now, string[]? stunServers = null)
    {
        var link = CourierBrokerLink.Create(IntoneCourier(lifetime, now), Identity, Suite, stunServers);
        link.Validate(Network, Suite, now);
        return link;
    }
}
