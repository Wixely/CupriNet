using CupriNet.Core;
using CupriNet.Courier;
using CupriNet.Vessel;

namespace CupriNet.Hosting;

public sealed partial class CupriNode
{
    private IWebRtcTransport? _courierTransport;
    private CourierBroker? _courierBroker;

    private async Task StartCourierAsync()
    {
        if (_options.Mode == ReachabilityMode.TorOnly || _options.CourierWebRtcTransport is null) return;
        if (ReferenceEquals(_options.WebRtcTransport, _options.CourierWebRtcTransport))
            throw new ArgumentException("Courier requires a separate WebRTC transport.");
        // The node's own requirement applies to its Courier endpoint as it does to every other.
        _courierBroker = new(_options.RequirePostQuantum
            ? _options.CourierOptions with { RequirePostQuantum = true }
            : _options.CourierOptions);
        _courierTransport = _options.CourierWebRtcTransport;
        _courierTransport.ChannelAccepted += OnCourierVessel;
        await _courierTransport.StartAsync(_lifetime.Token).ConfigureAwait(false);
    }

    private void OnCourierVessel(IVessel vessel) => _ = AcceptCourierAsync(vessel);

    private async Task AcceptCourierAsync(IVessel vessel)
    {
        try
        {
            await EnsureAddressAllowedAsync(vessel).ConfigureAwait(false);
            await _courierBroker!.AcceptAsync(vessel, Identity, Network, Suite, _lifetime.Token).ConfigureAwait(false);
        }
        catch
        {
            await vessel.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Mints a signed link to the separate Courier endpoint. Consumers use CourierClient, rather than a
    /// Shrine or overlay pairing, on this link. It advertises no hosted Shrine or ordinary peer referrals.
    /// Use IntoneCourierLink when sharing so the signature also binds the endpoint's Courier purpose.
    /// </summary>
    public Intonation IntoneCourier(TimeSpan lifetime, DateTimeOffset now)
    {
        EnsureClearnetPermitted("advertise a browser coordination endpoint");
        if (_courierTransport is null) throw new InvalidOperationException("Courier is not enabled on this node.");
        return IntonationMint.Intone(Identity, Suite, new IntonationOptions
        {
            Network = Network,
            Beacons = RemoteFacingBeacons(SelfBeacons()).Where(b => b.Kind != EndpointKind.Onion).ToArray(),
            WebRtc = _courierTransport.Parameters,
            Lifetime = lifetime,
            Moniker = _options.Moniker,
        }, now);
    }

    private async ValueTask DisposeCourierAsync()
    {
        if (_courierTransport is null) return;
        _courierTransport.ChannelAccepted -= OnCourierVessel;
        await _courierTransport.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Mints a purpose-bound Courier advertisement for sharing with browser clients.</summary>
    public CourierBrokerLink IntoneCourierLink(TimeSpan lifetime, DateTimeOffset now, string[]? stunServers = null)
    {
        var link = CourierBrokerLink.Create(IntoneCourier(lifetime, now), Identity, Suite, stunServers);
        link.Validate(Network, Suite, now);
        return link;
    }
}
