namespace CupriNet.Alembic;

/// <summary>
/// The most a decoder will read as a Seal's public key or signature. These are ceilings for parsing untrusted
/// bytes, not the sizes of a valid key: the verifier still demands the exact lengths of its scheme. They are set
/// once here so that a change of Seal moves one definition, not a number repeated in every document's decoder.
/// </summary>
public static class SealLimits
{
    /// <summary>Ceiling on a Seal public key, in bytes. An Ed25519 key is 32.</summary>
    public const int MaxPublicKeyBytes = 64;

    /// <summary>Ceiling on a Seal signature, in bytes. An Ed25519 signature is 64.</summary>
    public const int MaxSignatureBytes = 128;
}
