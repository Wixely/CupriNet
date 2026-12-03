using System.Net;
using System.Threading.Channels;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Core;
using CupriNet.Vessel;
using Microsoft.JSInterop;

namespace CupriNet.Courier.Browser;

/// <summary>Browser-native WebRTC with an explicit STUN policy and no TURN or media.</summary>
public sealed class BrowserRtc(IJSObjectReference module) : IAsyncDisposable
{
    public static async Task<BrowserRtc> CreateAsync(IJSRuntime js)
        => new(await js.InvokeAsync<IJSObjectReference>("import", "./_content/CupriNet.Courier.Browser/courier.js"));

    public async Task<BrowserPeerConnection> CreatePeerAsync(string[]? stunServers = null, CancellationToken ct = default)
        => new(module, await module.InvokeAsync<int>("create", ct, [stunServers ?? []]));

    /// <summary>Call through CourierClient's transport factory, after its relay-approval callback.</summary>
    public async Task<IVessel> DialBrokerAsync(CourierBrokerLink link, ICryptoSuite suite, CancellationToken ct = default)
    {
        link.Validate(link.Endpoint.Network, suite, DateTimeOffset.UtcNow);
        var endpoint = link.Endpoint.WebRtc!;
        var beacon = link.Endpoint.Beacons.FirstOrDefault(b => b.Kind != EndpointKind.Onion)
            ?? throw new InvalidOperationException("The broker has no clearnet address.");
        var connection = await CreatePeerAsync(ct: ct);
        try
        {
            await module.InvokeVoidAsync("dialStatic", ct, connection.Id, new
            {
                host = beacon.Host,
                port = endpoint.Port,
                ufrag = endpoint.IceUfrag,
                password = endpoint.IcePassword,
                fingerprint = Convert.ToHexString(endpoint.Fingerprint),
            });
            return new DataChannelVessel(await connection.OpenAsync(ct));
        }
        catch { await connection.DisposeAsync(); throw; }
    }

    public ValueTask DisposeAsync() => module.DisposeAsync();
}

public sealed record BrowserFingerprints(byte[] Local, byte[] Remote);

/// <summary>One direct peer connection, including its finite gathered offer/answer exchange.</summary>
public sealed class BrowserPeerConnection(IJSObjectReference module, int id) : IAsyncDisposable
{
    internal int Id => id;
    public Task<CourierDescription> OfferAsync(CancellationToken ct = default)
        => module.InvokeAsync<CourierDescription>("offer", ct, id).AsTask();
    public Task<CourierDescription> AnswerAsync(CourierDescription offer, CancellationToken ct = default)
        => module.InvokeAsync<CourierDescription>("answer", ct, id, offer).AsTask();
    public ValueTask ApplyAnswerAsync(CourierDescription answer, CancellationToken ct = default)
        => module.InvokeVoidAsync("applyAnswer", ct, id, answer);
    public Task<BrowserFingerprints> FingerprintsAsync(CancellationToken ct = default)
        => module.InvokeAsync<BrowserFingerprints>("fingerprints", ct, id).AsTask();

    public async Task<BrowserDataChannel> OpenAsync(CancellationToken ct = default)
    {
        var maximum = await module.InvokeAsync<int>("waitOpen", ct, id);
        var channel = new BrowserDataChannel(module, id, maximum);
        try
        {
            await channel.AttachAsync(ct);
            return channel;
        }
        catch { await channel.DisposeAsync(); throw; }
    }

    public ValueTask DisposeAsync() => module.InvokeVoidAsync("close", id);
}

/// <summary>A bounded, reliable ordered message transport. Cancelling receive leaves no pending JS reader.</summary>
public sealed class BrowserDataChannel : IDataChannel
{
    private readonly IJSObjectReference _module;
    private readonly int _id;
    private readonly Channel<byte[]> _received = Channel.CreateBounded<byte[]>(128);
    private readonly DotNetObjectReference<BrowserDataChannel> _reference;
    private int _disposed;
    internal BrowserDataChannel(IJSObjectReference module, int id, int maximum)
    {
        (_module, _id, MaxMessageBytes) = (module, id, maximum);
        _reference = DotNetObjectReference.Create(this);
    }
    public int MaxMessageBytes { get; }
    public EndPoint? RemoteEndPoint => null;
    public EndPoint? LocalEndPoint => null;
    internal ValueTask AttachAsync(CancellationToken ct) => _module.InvokeVoidAsync("attach", ct, _id, _reference);

    [JSInvokable]
    public void Message(byte[] bytes)
    {
        if (bytes.Length > MaxMessageBytes || !_received.Writer.TryWrite(bytes))
        {
            _received.Writer.TryComplete(new IOException("The WebRTC receive queue exceeded its limit."));
            _ = DisposeAsync();
        }
    }
    [JSInvokable]
    public void Closed() => _received.Writer.TryComplete();

    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        try { return await _received.Reader.ReadAsync(cancellationToken); }
        catch (ChannelClosedException) { return null; }
    }
    public async ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (message.Length > MaxMessageBytes) throw new IOException("WebRTC message exceeds the negotiated limit.");
        try { await _module.InvokeVoidAsync("send", cancellationToken, _id, message.ToArray()); }
        catch { await DisposeAsync(); throw; }
    }
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _received.Writer.TryComplete();
        try { await _module.InvokeVoidAsync("close", _id); }
        finally { _reference.Dispose(); }
    }
}
