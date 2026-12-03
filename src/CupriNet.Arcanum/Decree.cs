using CupriNet.Abstractions;
using CupriNet.Alembic;
using CupriNet.Codex;
using CupriNet.Core;
using CupriNet.Marks;

namespace CupriNet.Arcanum;

/// <summary>
/// A signed, short-lived advertisement that a provider keeps a particular Arcanum. It is opaque to
/// observers: it carries only the rotating Glyph (never the Watchword or the stable Ascendant), the
/// provider identity, and reachability. Placed at nodes near the channel's Ascendant and matched by the
/// current Glyph, so only Watchword-holders can recognise it, and only for the current epoch window.
/// </summary>
public sealed record Decree
{
    public required byte Version { get; init; }
    public required byte[] Glyph { get; init; }
    public required byte[] ProviderSealPublicKey { get; init; }
    public required IReadOnlyList<Beacon> Endpoints { get; init; }
    public required long ExpiresAtUnix { get; init; }
    public required ulong SequenceNumber { get; init; }
    public required byte[] Signature { get; init; }

    /// <summary>
    /// The exact body bytes the signature was made over, when this value was decoded from the wire (null for one
    /// built locally). When present they are what gets verified and what gets re-encoded, so a document passes
    /// through this node byte-for-byte: fields a newer build appended after the ones this build knows stay under
    /// the signature instead of being dropped and breaking it. They are only used while they still say what the
    /// fields say: change a field with <c>with</c> and the value is encoded afresh, so a tampered copy never
    /// verifies on the strength of the original's bytes.
    /// </summary>
    public byte[]? SignedBody { get; init; }

    public Sigil ProviderSigil => Sigil.FromSealPublicKey(ProviderSealPublicKey);
}

/// <summary>Canonical serialization for <see cref="Decree"/> (signed body + signature envelope).</summary>
public static class DecreeCodec
{
    public const byte CurrentVersion = 3;
    public const int MaxEndpoints = 8;

    public static byte[] EncodeBody(Decree decree)
    {
        ArgumentNullException.ThrowIfNull(decree);
        var w = new CodexWriter();
        w.WriteByte(decree.Version);
        w.WriteBytes(decree.Glyph);
        w.WriteBytes(decree.ProviderSealPublicKey);
        BeaconCodec.Write(w, decree.Endpoints, MaxEndpoints);
        w.WriteUInt64((ulong)decree.ExpiresAtUnix);
        w.WriteUInt64(decree.SequenceNumber);
        return w.ToArray();
    }

    public static byte[] Encode(Decree decree)
    {
        ArgumentNullException.ThrowIfNull(decree);
        var w = new CodexWriter();
        w.WriteBytes(SignedBody(decree));
        w.WriteBytes(decree.Signature);
        return w.ToArray();
    }

    public static (Decree Decree, byte[] SignedBody) Decode(ReadOnlySpan<byte> document)
    {
        var reader = new CodexReader(document);
        var body = reader.ReadBytes().ToArray();
        var signature = reader.ReadBytes().ToArray();
        return (DecodeBody(body) with { Signature = signature, SignedBody = body }, body);
    }

    /// <summary>The bytes a Decree's signature covers: the ones it arrived with, or its encoding if built here.</summary>
    public static byte[] SigningInput(Decree decree)
        => SealDomain.Input(SealDomain.Label("decree", decree.Version), SignedBody(decree));

    /// <summary>The bytes an advert's signature covers: the ones it arrived with, or its encoding if built here.</summary>
    public static byte[] SignedBody(Decree decree)
    {
        ArgumentNullException.ThrowIfNull(decree);
        var encoded = EncodeBody(decree);
        if (decree.SignedBody is not { } received)
            return encoded;
        // Use the received bytes only while the fields are still the ones those bytes decode to.
        try { return EncodeBody(DecodeBody(received)).AsSpan().SequenceEqual(encoded) ? received : encoded; }
        catch (CodexFormatException) { return encoded; }
    }

    private static Decree DecodeBody(ReadOnlySpan<byte> body)
    {
        var r = new CodexReader(body);
        var version = r.ReadByte();
        var glyph = r.ReadBytes().ToArray();
        if (glyph.Length is 0 or > 64)
            throw new CodexFormatException("Invalid Glyph length.");
        var providerKey = r.ReadBytes().ToArray();
        if (providerKey.Length is 0 or > SealLimits.MaxPublicKeyBytes)
            throw new CodexFormatException("Invalid provider Seal public key length.");
        var endpoints = BeaconCodec.Read(ref r, MaxEndpoints);
        var expiresAt = (long)r.ReadUInt64();
        var sequence = r.ReadUInt64();

        return new Decree
        {
            Version = version,
            Glyph = glyph,
            ProviderSealPublicKey = providerKey,
            Endpoints = endpoints,
            ExpiresAtUnix = expiresAt,
            SequenceNumber = sequence,
            Signature = [],
        };
    }
}

/// <summary>Creates and verifies Decrees.</summary>
public static class DecreeSigner
{
    /// <summary>Signs a Decree for an explicit Glyph.</summary>
    public static Decree Create(NodeIdentity provider, byte[] glyph, IReadOnlyList<Beacon> endpoints, DateTimeOffset expiresAt, ulong sequenceNumber, ICryptoSuite suite)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(glyph);
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(suite);

        var draft = new Decree
        {
            // Stamp the highest Decree version this build supports, per the CupriMark catalogue (the single
            // source of versioning truth). Consumers accept it via DecreeValidator.IsVersionAcceptable.
            Version = checked((byte)CupriMarks.Supported(CupriMarks.Decree).Max),
            Glyph = glyph,
            ProviderSealPublicKey = provider.PublicKey.ToArray(),
            Endpoints = endpoints,
            ExpiresAtUnix = expiresAt.ToUnixTimeSeconds(),
            SequenceNumber = sequenceNumber,
            Signature = [],
        };

        var signature = suite.CreateSigner(provider.Seal.PrivateKey).Sign(DecreeCodec.SigningInput(draft));
        return draft with { Signature = signature };
    }

    /// <summary>Publishes a Decree for the current epoch's Glyph of a channel.</summary>
    public static Decree Publish(NodeIdentity provider, ArcanumKeys keys, IReadOnlyList<Beacon> endpoints, TimeSpan lifetime, ulong sequenceNumber, ICryptoSuite suite, DateTimeOffset now, long turningSeconds = Glyph.DefaultTurningSeconds)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var glyph = Glyph.Current(keys, now, suite, turningSeconds);
        return Create(provider, glyph, endpoints, now.Add(lifetime), sequenceNumber, suite);
    }

    /// <summary>Verifies a Decree's signature against the provider's Seal.</summary>
    public static bool Verify(Decree decree, ICryptoSuite suite)
    {
        ArgumentNullException.ThrowIfNull(decree);
        ArgumentNullException.ThrowIfNull(suite);
        return suite.Verifier.Verify(DecreeCodec.SigningInput(decree), decree.Signature, decree.ProviderSealPublicKey);
    }
}

/// <summary>Matches a Decree to a channel the caller holds the Watchword for.</summary>
public static class DecreeValidator
{
    /// <summary>
    /// Whether this build accepts the Decree's document version (CupriMark) — a version we support, at or
    /// above our security floor, and not buried. Keys-free, so a storing/relaying node can refuse a
    /// too-new or superseded advert before it ever holds the Watchword.
    /// </summary>
    public static bool IsVersionAcceptable(Decree decree)
    {
        ArgumentNullException.ThrowIfNull(decree);
        return CupriMarks.Accepts(CupriMarks.Decree, decree.Version);
    }

    /// <summary>True if the Decree's version is acceptable, it is unexpired, and its Glyph falls in the channel's current epoch window.</summary>
    public static bool Matches(Decree decree, ArcanumKeys keys, DateTimeOffset now, ICryptoSuite suite, long turningSeconds = Glyph.DefaultTurningSeconds)
    {
        ArgumentNullException.ThrowIfNull(decree);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(suite);

        if (!IsVersionAcceptable(decree))
            return false;

        if (now.ToUnixTimeSeconds() > decree.ExpiresAtUnix)
            return false;

        foreach (var glyph in Glyph.Window(keys, now, suite, turningSeconds))
        {
            if (glyph.AsSpan().SequenceEqual(decree.Glyph))
                return true;
        }

        return false;
    }
}
