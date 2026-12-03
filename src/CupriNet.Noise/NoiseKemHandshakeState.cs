using CupriNet.Alembic;

namespace CupriNet.Noise;

/// <summary>
/// The CupriNet_KEMNN_MLKEM1024_AESGCM_SHA512 handshake: one ephemeral ML-KEM-1024 exchange driving Noise's
/// symmetric state.
///
/// <code>
///   -> e       the initiator's fresh encapsulation key
///   &lt;- ekem    the ciphertext the responder encapsulated to it; the shared secret is mixed into the key
/// </code>
///
/// Neither side has a static key, so this authenticates nobody: it gives two parties a forward-secret encrypted
/// channel and a handshake hash that covers everything either of them sent. Whoever needs to know who is on the
/// other end signs that hash afterwards. Drive it with one <see cref="WriteMessage"/> and one
/// <see cref="ReadMessage"/> per side; when complete, call <see cref="Split"/> for the transport ciphers.
/// </summary>
public sealed class NoiseKemHandshakeState
{
    /// <summary>The protocol name. It is shorter than the hash, so the initial handshake hash is the name, zero-padded.</summary>
    public const string ProtocolName = "CupriNet_KEMNN_MLKEM1024_AESGCM_SHA512";

    private const int MessageCount = 2;

    private readonly IKem _kem;
    private readonly NoiseSymmetricState _symmetric;
    private readonly bool _initiator;
    private readonly Func<(byte[] DecapsulationKey, byte[] EncapsulationKey)> _generateEphemeral;
    private readonly Func<byte[], (byte[] Ciphertext, byte[] SharedSecret)> _encapsulate;

    private byte[]? _decapsulationKey;
    private byte[]? _remoteEncapsulationKey;
    private int _messageIndex;

    /// <summary>Creates a handshake for the given role.</summary>
    /// <param name="ephemeralFactory">
    /// Source of the initiator's key pair. Leave null in production (uses the suite's secure generator);
    /// tests inject a fixed pair to reproduce known-answer vectors.
    /// </param>
    /// <param name="encapsulate">
    /// The responder's encapsulation. Leave null in production (uses the suite's, with fresh randomness);
    /// tests inject a deterministic one to reproduce known-answer vectors.
    /// </param>
    public NoiseKemHandshakeState(
        ICryptoSuite suite, bool initiator,
        ReadOnlyMemory<byte> prologue = default,
        Func<(byte[] DecapsulationKey, byte[] EncapsulationKey)>? ephemeralFactory = null,
        Func<byte[], (byte[] Ciphertext, byte[] SharedSecret)>? encapsulate = null)
    {
        ArgumentNullException.ThrowIfNull(suite);
        _kem = suite.Kem;
        _initiator = initiator;
        _generateEphemeral = ephemeralFactory ?? _kem.Generate;
        _encapsulate = encapsulate ?? (key => _kem.Encapsulate(key));
        _symmetric = new NoiseSymmetricState(NoiseAlgorithms.For(suite, NoiseCiphers.AesGcmSha512), ProtocolName);
        _symmetric.MixHash(prologue.Span); // empty by default
    }

    /// <summary>True once both handshake messages have been processed.</summary>
    public bool HandshakeComplete => _messageIndex >= MessageCount;

    /// <summary>Writes this side's handshake message, embedding an optional payload.</summary>
    public byte[] WriteMessage(ReadOnlySpan<byte> payload = default)
    {
        EnsureTurn(writing: true);
        var buffer = new List<byte>();

        if (_initiator)
        {
            // -> e
            var ephemeral = _generateEphemeral();
            _decapsulationKey = ephemeral.DecapsulationKey;
            buffer.AddRange(ephemeral.EncapsulationKey);
            _symmetric.MixHash(ephemeral.EncapsulationKey);
        }
        else
        {
            // <- ekem
            byte[] ciphertext, secret;
            try
            {
                (ciphertext, secret) = _encapsulate(_remoteEncapsulationKey!);
            }
            catch (ArgumentException)
            {
                throw new NoiseException("The peer's encapsulation key is not a valid ML-KEM-1024 key.");
            }

            buffer.AddRange(ciphertext);
            _symmetric.MixHash(ciphertext);
            _symmetric.MixKey(secret);
        }

        buffer.AddRange(_symmetric.EncryptAndHash(payload));
        _messageIndex++;
        return buffer.ToArray();
    }

    /// <summary>Reads the peer's handshake message, returning any embedded payload.</summary>
    public byte[] ReadMessage(ReadOnlySpan<byte> message)
    {
        EnsureTurn(writing: false);
        int offset;

        if (_initiator)
        {
            // <- ekem
            offset = _kem.CiphertextSize;
            if (message.Length < offset)
                throw new NoiseException("Handshake message is too short for the KEM ciphertext.");
            var ciphertext = message[..offset];
            _symmetric.MixHash(ciphertext);
            _symmetric.MixKey(_kem.Decapsulate(_decapsulationKey, ciphertext));
            _decapsulationKey = null; // used once; forward secrecy rests on forgetting it
        }
        else
        {
            // -> e
            offset = _kem.EncapsulationKeySize;
            if (message.Length < offset)
                throw new NoiseException("Handshake message is too short for the encapsulation key.");
            _remoteEncapsulationKey = message[..offset].ToArray();
            _symmetric.MixHash(_remoteEncapsulationKey);
        }

        var payload = _symmetric.DecryptAndHash(message[offset..]);
        _messageIndex++;
        return payload;
    }

    /// <summary>After the handshake completes, derives the transport ciphers for this role.</summary>
    public NoiseTransport Split()
    {
        if (!HandshakeComplete)
            throw new NoiseException("Handshake is not complete.");

        var (first, second) = _symmetric.Split();
        // Initiator sends with the first cipher and receives with the second; responder is the mirror.
        var send = _initiator ? first : second;
        var receive = _initiator ? second : first;
        return new NoiseTransport(send, receive, remoteStaticPublicKey: [], _symmetric.HandshakeHash);
    }

    private void EnsureTurn(bool writing)
    {
        if (HandshakeComplete)
            throw new NoiseException("Handshake is already complete.");
        var initiatorTurn = _messageIndex % 2 == 0;
        var myTurn = initiatorTurn == _initiator;
        if (myTurn != writing)
            throw new NoiseException(writing ? "Not this party's turn to write." : "Not this party's turn to read.");
    }
}
