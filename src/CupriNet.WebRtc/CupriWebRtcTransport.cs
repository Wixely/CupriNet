using System.Net;
using CupriNet.Core;
using CupriNet.Hosting;
using CupriNet.Vessel;
using CupriWebRTC;
using CupriWebRTC.Ice;

namespace CupriNet.WebRtc;

/// <summary>
/// A concrete <see cref="IWebRtcTransport"/> backed by the CupriWebRTC package: binds a UDP socket and runs the
/// ICE-lite / DTLS / SCTP stack so browsers can open WebRTC DataChannels to the node with no signalling server
/// (the node's signed Intonation carries the static <see cref="Parameters"/> the browser dials). Each opened channel
/// is wrapped as an <see cref="IVessel"/> and raised on <see cref="ChannelAccepted"/>; the node then runs its ordinary
/// Toll + Noise + Consecration stack over it. Many browsers are served on the one socket (demultiplexed by source
/// address), each an independent peer. Supply it via <see cref="CupriNodeOptions.WebRtcTransport"/>.
/// </summary>
public sealed class CupriWebRtcTransport : IWebRtcTransport
{
    private readonly WebRtcListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private CancellationTokenSource? _linked;
    private Task? _run;
    private int _disposed;

    /// <summary>Binds a WebRTC listener on <paramref name="bind"/> (use port 0 to let the OS choose). ICE credentials
    /// are generated fresh; an Intonation is a short-lived snapshot, so stable creds across restarts aren't needed.
    /// <paramref name="maxSessions"/> caps concurrent browser peers (a Ward against a public endpoint being swamped);
    /// <paramref name="sessionIdleTimeout"/> evicts a peer that has gone silent (null = the library default).</summary>
    /// <param name="peerMaxMessageBytes">
    /// The largest single message peers advertise they can receive, when that is known — it caps what this endpoint
    /// will <em>send</em> them. Leave null and this stack's own 256 KiB stands, which is what every measured pairing
    /// agrees to.
    ///
    /// <para>There is usually nobody to learn it from. The value lives in a peer's SDP, and this path has no
    /// signalling: the node publishes static parameters in a signed link and a browser synthesises its answer
    /// locally, so its offer never reaches us. Set this only if you know the peers you serve are limited — a stack
    /// or middlebox at the 64 KiB interoperable floor — in which case saying so here stops this endpoint sending
    /// frames it will refuse.</para>
    /// </param>
    public CupriWebRtcTransport(IPEndPoint bind, int maxSessions = WebRtcListener.DefaultMaxSessions,
        TimeSpan? sessionIdleTimeout = null, int? peerMaxMessageBytes = null)
    {
        ArgumentNullException.ThrowIfNull(bind);
        _listener = new WebRtcListener(bind, IceCredentials.Generate(), maxSessions: maxSessions,
            sessionIdleTimeout: sessionIdleTimeout, peerMaxMessageBytes: peerMaxMessageBytes ?? 0);
        _listener.ChannelOpened += OnChannelOpened;
        _listener.SessionSecured += (remote, version) => SessionSecured?.Invoke(remote, version);
        _listener.SessionFaulted += (remote, error) => SessionFaulted?.Invoke(remote, error);
    }

    /// <inheritdoc/>
    public event Action<IVessel>? ChannelAccepted;

    /// <summary>Raised when a browser's DTLS handshake completes: (peer address, negotiated version — <c>"DTLS 1.3"</c>
    /// for browsers, <c>"DTLS 1.2"</c> for the BouncyCastle fallback). Handy to confirm which path a peer took.</summary>
    public event Action<IPEndPoint, string>? SessionSecured;

    /// <summary>Raised when a browser's session fails to establish (e.g. the DTLS handshake), with the cause.</summary>
    public event Action<IPEndPoint, Exception>? SessionFaulted;

    /// <inheritdoc/>
    public WebRtcEndpoint Parameters
    {
        get
        {
            var p = _listener.Parameters;
            return new WebRtcEndpoint
            {
                IceUfrag = p.IceUfrag,
                IcePassword = p.IcePassword,
                FingerprintAlgorithm = p.FingerprintAlgorithm,
                Fingerprint = p.Fingerprint,
                Port = p.Port,
            };
        }
    }

    /// <summary>The bound local endpoint (reflects the OS-assigned port when 0 was requested).</summary>
    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    /// <summary>The number of live browser sessions.</summary>
    public int SessionCount => _listener.SessionCount;

    /// <inheritdoc/>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        // RunAsync is the ICE receive loop; it runs until the transport is disposed or the caller cancels.
        _linked = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token, cancellationToken);
        _run = _listener.RunAsync(_linked.Token);
        return Task.CompletedTask;
    }

    // Each browser's DataChannel becomes its own vessel; the node pairs and surfaces it as an independent peer.
    private void OnChannelOpened(WebRtcChannel channel)
        => ChannelAccepted?.Invoke(new DataChannelVessel(new WebRtcDataChannel(channel, _listener.LocalEndPoint)));

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await _cts.CancelAsync().ConfigureAwait(false);
        await _listener.DisposeAsync().ConfigureAwait(false);
        if (_run is not null)
        {
            try { await _run.ConfigureAwait(false); }
            catch { /* cancellation / shutdown */ }
        }
        _linked?.Dispose();
        _cts.Dispose();
    }
}
