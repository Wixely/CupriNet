using System.Security.Cryptography;
using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Arcanum;
using CupriNet.Codex;
using CupriNet.Core;
using CupriNet.Courier;
using CupriNet.Rites;
using CupriNet.Vessel;
using Xunit;

namespace CupriNet.UnitTests;

public class CourierPeerTests
{
    private static readonly Concordium Network = new("courier-peer.test");
    private static readonly WebRtcEndpoint Endpoint = new()
    {
        IceUfrag = "abcd",
        IcePassword = new string('x', 22),
        FingerprintAlgorithm = "sha-256",
        Fingerprint = new byte[32],
        Port = 43821,
    };

    private static (CourierInvitation Invite, NodeIdentity Host, Watchword Channel) Invitation(string[]? discoveryServers = null)
    {
        var suite = CryptoSuites.Secure();
        var broker = NodeIdentity.Generate(suite);
        var now = DateTimeOffset.UtcNow;
        var endpoint = IntonationMint.Intone(broker, suite, new()
        {
            Network = Network,
            Beacons = [new(EndpointKind.Manual, "example.test", 43820)],
            WebRtc = Endpoint,
            Lifetime = TimeSpan.FromMinutes(30),
        }, now);
        var link = CourierBrokerLink.Create(endpoint, broker, suite, discoveryServers ?? ["stun:example.test:3478"]);
        var host = NodeIdentity.Generate(suite);
        var channel = Watchword.Generate("BrowserPeers");
        return (CourierInvitation.Create(host, link, channel.Obscuration.Concat(channel.Obscuration).ToArray(), channel,
            TimeSpan.FromMinutes(15), now, suite), host, channel);
    }

    [Fact]
    public void Invitation_RoundTrips_WithPurposeExpiryAndSignedDiscovery()
    {
        var (invite, host, channel) = Invitation();
        var parsed = CourierInvitation.Parse(invite.ToUri());
        Assert.Equal(host.Sigil, parsed.PeerSigil);
        Assert.Equal(channel.ToString(), parsed.Validate(Network, CryptoSuites.Secure(), DateTimeOffset.UtcNow).ToString());
        Assert.Equal("stun:example.test:3478", Assert.Single(parsed.Broker.DiscoveryServers));
        Assert.Throws<CodexFormatException>(() => parsed.Validate(Network, CryptoSuites.Secure(), DateTimeOffset.UtcNow.AddHours(1)));
        Assert.Throws<CodexFormatException>(() => parsed.Validate(new("another.network"), CryptoSuites.Secure(), DateTimeOffset.UtcNow));
        Assert.Throws<CodexFormatException>(() => CourierBrokerLink.Parse(invite.ToUri()));
    }

    [Fact]
    public void LinkSignatures_AreMadeUnderTheDocumentLabel()
    {
        var (invite, _, _) = Invitation();
        var suite = CryptoSuites.Secure();

        // Every Seal signature covers label ‖ 0x00 ‖ body, and the label names the kind of link.
        var (brokerBody, brokerSignature) = LinkEncoding.Parse(invite.Broker.ToUri(), CourierBrokerLink.Prefix);
        var brokerKey = invite.Broker.Endpoint.InviterSealPublicKey;
        Assert.True(suite.Verifier.Verify(SealDomain.Input("cuprinet/courier/broker-link/v1", brokerBody), brokerSignature, brokerKey));
        Assert.False(suite.Verifier.Verify(brokerBody, brokerSignature, brokerKey));
        Assert.False(suite.Verifier.Verify(SealDomain.Input("cuprinet/courier/invitation/v1", brokerBody), brokerSignature, brokerKey));

        var (body, signature) = LinkEncoding.Parse(invite.ToUri(), CourierInvitation.Prefix);
        Assert.True(suite.Verifier.Verify(SealDomain.Input("cuprinet/courier/invitation/v1", body), signature, invite.PeerPublicKey));
        Assert.False(suite.Verifier.Verify(body, signature, invite.PeerPublicKey));
    }

    [Fact]
    public async Task Joining_RefusesAnInvitationForAnotherNetwork()
    {
        var (invite, _, _) = Invitation();
        var suite = CryptoSuites.Secure();
        var (_, b) = CourierTests.PairChannel.Create();

        // The invitation is valid, for its own Concordium. The application expects a different one.
        await Assert.ThrowsAsync<CodexFormatException>(() => CourierPeerSession.JoinAsync(
            new DataChannelVessel(b), NodeIdentity.Generate(suite), invite, new("another.network"),
            new byte[32], new byte[32], suite));
    }

    [Fact]
    public void ChangedHandleEndpointAndDiscovery_AreNotAuthenticatedByTheOldSignature()
    {
        var (invite, _, _) = Invitation();
        var suite = CryptoSuites.Secure();
        var now = DateTimeOffset.UtcNow;
        Assert.Throws<CodexFormatException>(() => (invite with { Handle = RandomNumberGenerator.GetBytes(32) }).Validate(Network, suite, now));
        Assert.Throws<CodexFormatException>(() => (invite.Broker with { StunServers = ["stun:other.test:3478"] }).Validate(Network, suite, now));
        var endpoint = invite.Broker.Endpoint with { WebRtc = Endpoint with { Port = 1 } };
        Assert.Throws<CodexFormatException>(() => (invite.Broker with { Endpoint = endpoint }).Validate(Network, suite, now));
        Assert.Throws<CodexFormatException>(() => CourierInvitation.Parse(new string('x', 32769)));
    }

    [Fact]
    public async Task SocketFreePeerSessions_AuthenticateAndRespectTheNegotiatedMessageLimit()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = cts.Token;
        var suite = CryptoSuites.Secure();
        var (invite, host, channel) = Invitation();
        var (a, b) = CourierTests.PairChannel.Create();
        a.MessageLimit = 65536; b.MessageLimit = 262144;
        var offer = RandomNumberGenerator.GetBytes(32); var answer = RandomNumberGenerator.GetBytes(32);
        var accepting = CourierPeerSession.AcceptAsync(new DataChannelVessel(a), host, channel, Network, answer, offer, suite, ct);
        await using var guest = await CourierPeerSession.JoinAsync(new DataChannelVessel(b), NodeIdentity.Generate(suite), invite, Network, offer, answer, suite, ct);
        await using var accepted = await accepting;
        Assert.Equal(host.Sigil, guest.PeerSigil);
        Assert.Equal(65536 - CourierPeerSession.FramingReserve, guest.Conduits.MaxPayloadBytes);
        Assert.Equal(guest.Conduits.MaxPayloadBytes, accepted.Conduits.MaxPayloadBytes);
        var payload = RandomNumberGenerator.GetBytes(guest.Conduits.MaxPayloadBytes);
        await guest.Conduits.SendAsync(new() { ProtocolId = 1, SchemaVersion = 1, Flags = 0, Payload = payload }, ct);
        Assert.Equal(payload, (await accepted.Conduits.ReceiveAsync(ct))!.Payload);
        // The largest payload, signed and sealed, still fits the smaller side's message ceiling.
        Assert.True(b.LastMessageBytes <= 65536, $"{b.LastMessageBytes} bytes on the wire");
        await Assert.ThrowsAsync<CodexFormatException>(() => guest.Conduits.SendAsync(new()
        {
            ProtocolId = 1,
            SchemaVersion = 1,
            Flags = 0,
            Payload = new byte[payload.Length + 1],
        }, ct));
    }

    [Theory]
    [InlineData("stun:example.test:0")]
    [InlineData("stun:example.test:99999")]
    [InlineData("turn:example.test:3478")]
    [InlineData("stun:example.test?transport=tcp")]
    public void DiscoveryEndpoints_RejectInvalidPortsAndRelayConfiguration(string server)
    {
        Assert.Throws<CodexFormatException>(() => Invitation([server]));
    }

    [Theory]
    [InlineData("identity")]
    [InlineData("dtls")]
    [InlineData("channel")]
    public async Task SubstitutedPeerDtlsPipeOrChannel_CannotCompleteAuthentication(string substitution)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var suite = CryptoSuites.Secure();
        var (invite, host, channel) = Invitation();
        var (a, b) = CourierTests.PairChannel.Create();
        var offer = RandomNumberGenerator.GetBytes(32); var answer = RandomNumberGenerator.GetBytes(32);
        var accepting = CourierPeerSession.AcceptAsync(new DataChannelVessel(a), substitution == "identity" ? NodeIdentity.Generate(suite) : host,
            substitution == "channel" ? Watchword.Generate("WrongChannel") : channel, Network,
            substitution == "dtls" ? RandomNumberGenerator.GetBytes(32) : answer, offer, suite, cts.Token);
        var joining = CourierPeerSession.JoinAsync(new DataChannelVessel(b), NodeIdentity.Generate(suite), invite, Network, offer, answer, suite, cts.Token);
        await Assert.ThrowsAnyAsync<Exception>(() => Task.WhenAll(accepting, joining));
        Assert.False(accepting.IsCompletedSuccessfully && joining.IsCompletedSuccessfully);
    }
}
