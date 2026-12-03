namespace CupriNet.Alembic;

/// <summary>
/// The most a decoder will read as a Seal's public key or signature. These are ceilings for parsing untrusted
/// bytes, not the sizes of a valid key: the verifier still demands the exact lengths of its scheme. They are set
/// once here so that a change of Seal moves one definition, not a number repeated in every document's decoder.
/// </summary>
public static class SealLimits
{
    /// <summary>Ceiling on a Seal public key, in bytes: an Ed25519 key (32) and an ML-DSA-87 key (2592).</summary>
    public const int MaxPublicKeyBytes = 32 + 2592;

    /// <summary>Ceiling on a Seal signature, in bytes: an Ed25519 signature (64) and an ML-DSA-87 one (4627).</summary>
    public const int MaxSignatureBytes = 64 + 4627;
}
