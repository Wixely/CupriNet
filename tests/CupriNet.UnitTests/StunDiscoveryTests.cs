using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using CupriNet.WebRtc;
using Xunit;

namespace CupriNet.UnitTests;

public class StunDiscoveryTests
{
    private static byte[] Request()
    {
        var bytes = new byte[20];
        bytes[1] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(4), 0x2112A442);
        for (var i = 8; i < 20; i++) bytes[i] = (byte)i;
        return bytes;
    }
    [Theory]
    [InlineData("192.0.2.1")]
    [InlineData("2001:db8::1")]
    public void BindingResponse_ReportsOnlyTheSendersAddress(string host)
    {
        var request = Request();
        var address = IPAddress.Parse(host);
        var reply = StunDiscoveryServer.Reply(request, new(address, 54321))!;
        Assert.Equal((ushort)0x0101, BinaryPrimitives.ReadUInt16BigEndian(reply));
        Assert.Equal(request.AsSpan(4, 16).ToArray(), reply.AsSpan(4, 16).ToArray());
        Assert.Equal(54321, BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(26)) ^ 0x2112);
        var decoded = reply.AsSpan(28).ToArray();
        for (var i = 0; i < decoded.Length; i++) decoded[i] ^= request[4 + i];
        Assert.Equal(address, new IPAddress(decoded));
    }
    [Fact]
    public void MalformedAndForwardingRequests_AreDropped()
    {
        var remote = new IPEndPoint(IPAddress.Loopback, 1);
        Assert.Null(StunDiscoveryServer.Reply(new byte[512], remote));
        var changeRequest = new byte[28]; Request().CopyTo(changeRequest, 0);
        changeRequest[3] = 8; changeRequest[21] = 3; changeRequest[23] = 4;
        Assert.Null(StunDiscoveryServer.Reply(changeRequest, remote));
        var badLength = Request(); badLength[3] = 4;
        Assert.Null(StunDiscoveryServer.Reply(badLength, remote));
    }
    [Fact]
    public async Task StandaloneStun_AnswersRealUdpWithoutAnIcePassword()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await using var server = new StunDiscoveryServer(new(IPAddress.Loopback, 0));
        server.Start();
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await client.SendAsync(Request(), server.LocalEndPoint, cts.Token);
        var response = await client.ReceiveAsync(cts.Token);
        var port = BinaryPrimitives.ReadUInt16BigEndian(response.Buffer.AsSpan(26)) ^ 0x2112;
        Assert.Equal(((IPEndPoint)client.Client.LocalEndPoint!).Port, port);
    }
}
