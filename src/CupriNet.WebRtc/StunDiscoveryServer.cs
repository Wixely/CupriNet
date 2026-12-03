using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace CupriNet.WebRtc;

/// <summary>
/// Optional address discovery for browser ICE. Answers Binding requests about the sender's own address;
/// it performs no peer forwarding and allocates no session state. Hosts explicitly opt in and apply their fence.
/// </summary>
public sealed class StunDiscoveryServer : IAsyncDisposable
{
    private const uint Cookie = 0x2112A442;
    private readonly UdpClient _udp;
    private readonly Func<IPAddress, bool> _allowed;
    private readonly CancellationTokenSource _stop = new();
    private Task? _run;
    private readonly Dictionary<string, int> _sources = new();
    private long _window;
    private int _total;
    private int _disposed;

    public StunDiscoveryServer(IPEndPoint bind, Func<IPAddress, bool>? allowed = null)
    {
        _udp = new(bind);
        _allowed = allowed ?? (_ => true);
    }
    public IPEndPoint LocalEndPoint => (IPEndPoint)_udp.Client.LocalEndPoint!;
    public void Start() => _run ??= Run();

    private async Task Run()
    {
        try
        {
            while (true)
            {
                try
                {
                    var packet = await _udp.ReceiveAsync(_stop.Token).ConfigureAwait(false);
                    if (!_allowed(packet.RemoteEndPoint.Address)) continue;
                    var tick = Environment.TickCount64 / 1000;
                    if (tick != _window) { _window = tick; _total = 0; _sources.Clear(); }
                    var address = packet.RemoteEndPoint.Address;
                    if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
                    var bytes = address.GetAddressBytes();
                    var source = bytes.Length == 16 ? Convert.ToHexString(bytes.AsSpan(0, 8)) : address.ToString();
                    if (_total >= 500 || _sources.GetValueOrDefault(source) >= 20 || _sources.Count >= 500) continue;
                    _total++; _sources[source] = _sources.GetValueOrDefault(source) + 1;
                    var reply = Reply(packet.Buffer, packet.RemoteEndPoint);
                    if (reply is not null) await _udp.SendAsync(reply, packet.RemoteEndPoint, _stop.Token).ConfigureAwait(false);
                }
                catch (SocketException) when (!_stop.IsCancellationRequested) { }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (_stop.IsCancellationRequested) { }
    }

    internal static byte[]? Reply(ReadOnlySpan<byte> request, IPEndPoint remote)
    {
        if (request.Length is < 20 or > 512 || BinaryPrimitives.ReadUInt16BigEndian(request) != 1
            || BinaryPrimitives.ReadUInt32BigEndian(request[4..]) != Cookie
            || BinaryPrimitives.ReadUInt16BigEndian(request[2..]) != request.Length - 20) return null;
        for (var p = 20; p < request.Length;)
        {
            if (request.Length - p < 4) return null;
            var type = BinaryPrimitives.ReadUInt16BigEndian(request[p..]);
            var length = BinaryPrimitives.ReadUInt16BigEndian(request[(p + 2)..]);
            // This is public address discovery, not an ICE check or a change-address reflector.
            if (type is not (0x8022 or 0x8028 or 0x0000)) return null;
            p += 4 + ((length + 3) & ~3);
            if (p > request.Length) return null;
        }
        var address = remote.Address.IsIPv4MappedToIPv6 ? remote.Address.MapToIPv4() : remote.Address;
        var ip = address.GetAddressBytes();
        var reply = new byte[28 + ip.Length];
        BinaryPrimitives.WriteUInt16BigEndian(reply, 0x0101);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(2), (ushort)(reply.Length - 20));
        request.Slice(4, 16).CopyTo(reply.AsSpan(4));
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(20), 0x0020);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(22), (ushort)(4 + ip.Length));
        reply[25] = ip.Length == 4 ? (byte)1 : (byte)2;
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(26), (ushort)(remote.Port ^ (Cookie >> 16)));
        for (var i = 0; i < ip.Length; i++) reply[28 + i] = (byte)(ip[i] ^ request[4 + i]);
        return reply;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await _stop.CancelAsync().ConfigureAwait(false);
        _udp.Dispose();
        if (_run is not null) await _run.ConfigureAwait(false);
        _stop.Dispose();
    }
}
