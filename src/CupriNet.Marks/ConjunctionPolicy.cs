using CupriMark;

namespace CupriNet.Marks;

/// <summary>
/// Which Conjunction handshakes a node will run. Conjunction v3 (ML-KEM-1024) is a security bump over v2 (Noise_XX
/// over X25519), so the catalogue's floor is 3 and a node left to it refuses v2. Most nodes are not left to it:
/// they carry a <em>bridge</em>, a CupriMark floor override that keeps v2 acceptable while the network moves. A
/// bridge may end on a date, after which the node behaves as if it had none, with no new release.
///
/// <para>Whatever the policy, two nodes that both speak v3 run v3. The bridge only decides whether a peer limited
/// to v2 is still let in.</para>
/// </summary>
public sealed record ConjunctionPolicy
{
    /// <summary>The Conjunction that runs Noise_XX over X25519.</summary>
    public const ushort ClassicalOrdinal = 2;

    /// <summary>The Conjunction that runs the ML-KEM-1024 handshake.</summary>
    public const ushort PostQuantumOrdinal = 3;

    private ConjunctionPolicy(FloorOverride? bridge) => Bridge = bridge;

    /// <summary>Both handshakes, with no end date. The default.</summary>
    public static ConjunctionPolicy Bridged { get; } = new(new FloorOverride { AcceptFloor = ClassicalOrdinal });

    /// <summary>The post-quantum handshake only: a peer limited to v2 is refused.</summary>
    public static ConjunctionPolicy PostQuantumOnly { get; } = new((FloorOverride?)null);

    /// <summary>Both handshakes until <paramref name="end"/>, then the post-quantum one only.</summary>
    public static ConjunctionPolicy BridgedUntil(DateTimeOffset end)
        => new(new FloorOverride { AcceptFloor = ClassicalOrdinal, ExpiresAtUnixSeconds = end.ToUnixTimeSeconds() });

    /// <summary>The floor override this policy negotiates under, or null for none.</summary>
    public FloorOverride? Bridge { get; }

    /// <summary>
    /// Whether a peer limited to v2 would be accepted at <paramref name="now"/>. Asked of the negotiator itself, so
    /// the handshake a node offers and the version it then accepts can never disagree.
    /// </summary>
    public bool AllowsClassical(DateTimeOffset now)
        => CupriMarks.Negotiate(CupriMarks.Conjunction, OrdinalRange.Create(ClassicalOrdinal, ClassicalOrdinal), this, now).Accepted;
}
