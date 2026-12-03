using CupriNet.Alembic;

namespace CupriNet.Noise;

/// <summary>
/// The Noise_NNhfs_25519+MLKEM1024_AESGCM_SHA512 handshake: an ephemeral X25519 exchange and an ephemeral
/// ML-KEM-1024 exchange together, in the shape of Noise's hybrid-forward-secrecy extension.
///
/// <code>
///   -> e, e1          the initiator's fresh X25519 key and ML-KEM-1024 encapsulation key
///   &lt;- e, ee, ekem1   the responder's X25519 key; the DH of the two; the ciphertext it encapsulated to e1
/// </code>
///
/// Both shared secrets are mixed into the keys, so reading the session takes breaking X25519 and ML-KEM both:
/// it stands if either does. Neither side has a static key, so this authenticates nobody. It gives two parties a
/// forward-secret encrypted channel and a handshake hash that covers everything either of them sent; whoever needs
/// to know who is on the other end signs that hash afterwards. Drive it with one <see cref="WriteMessage"/> and one
/// <see cref="ReadMessage"/> per side; when complete, call <see cref="Split"/> for the transport ciphers.
/// </summary>
public sealed class NoiseKemHandshakeState
{
    /// <summary>The protocol name. It is shorter than the hash, so the initial handshake hash is the name, zero-padded.</summary>
    public const string ProtocolName = "Noise_NNhfs_25519+MLKEM1024_AESGCM_SHA512";

    private const int MessageCount = 2;
    private const int TagSize = 16;

    private readonly IKeyAgreement _dh;
    private readonly IKem _kem;
    private readonly NoiseSymmetricState _symmetric;
    private readonly bool _initiator;
    private readonly Func<(byte[] PrivateKey, byte[] PublicKey)> _generateEphemeral;
    private readonly Func<(byte[] DecapsulationKey, byte[] EncapsulationKey)> _generateKemEphemeral;
    private readonly Func<byte[], (byte[] Ciphertext, byte[] SharedSecret)> _encapsulate;

    private byte[]? _ephemeralPrivate;
    private byte[]? _decapsulationKey;
    private byte[]? _remoteEphemeral;
    private byte[]? _remoteEncapsulationKey;
    private int _messageIndex;

    /// <summary>Creates a handshake for the given role.</summary>
    /// <param name="ephemeralFactory">
    /// Source of the initiator's ML-KEM key pair. Leave null in production (uses the suite's secure generator);
    /// tests inject a fixed pair to reproduce known-answer vectors.
    /// </param>
    /// <param name="encapsulate">
    /// The responder's encapsulation. Leave null in production (uses the suite's, with fresh randomness);
    /// tests inject a deterministic one to reproduce known-answer vectors.
    /// </param>
    /// <param name="agreementFactory">
    /// Source of this side's X25519 key pair. Leave null in production; tests inject a fixed pair.
    /// </param>
    public NoiseKemHandshakeState(
        ICryptoSuite suite, bool initiator,
        ReadOnlyMemory<byte> prologue = default,
        Func<(byte[] DecapsulationKey, byte[] EncapsulationKey)>? ephemeralFactory = null,
        Func<byte[], (byte[] Ciphertext, byte[] SharedSecret)>? encapsulate = null,
        Func<(byte[] PrivateKey, byte[] PublicKey)>? agreementFactory = null)
    {
        ArgumentNullException.ThrowIfNull(suite);
        _dh = suite.Agreement;
        _kem = suite.Kem;
        _initiator = initiator;
        _generateEphemeral = agreementFactory ?? _dh.Generate;
        _generateKemEphemeral = ephemeralFactory ?? _kem.Generate;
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

        // e
        var ephemeral = _generateEphemeral();
        _ephemeralPrivate = ephemeral.PrivateKey;
        buffer.AddRange(ephemeral.PublicKey);
        _symmetric.MixHash(ephemeral.PublicKey);

        if (_initiator)
        {
            // e1
            var kemEphemeral = _generateKemEphemeral();
            _decapsulationKey = kemEphemeral.DecapsulationKey;
            buffer.AddRange(_symmetric.EncryptAndHash(kemEphemeral.EncapsulationKey)); // no key yet: in the clear
        }
        else
        {
            // ee
            MixAgreement();

            // ekem1
            byte[] ciphertext, secret;
            try
            {
                (ciphertext, secret) = _encapsulate(_remoteEncapsulationKey!);
            }
            catch (ArgumentException)
            {
                throw new NoiseException("The peer's encapsulation key is not a valid ML-KEM-1024 key.");
            }

            buffer.AddRange(_symmetric.EncryptAndHash(ciphertext));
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

        // e
        var offset = _dh.PublicKeySize;
        if (message.Length < offset)
            throw new NoiseException("Handshake message is too short for the ephemeral key.");
        _remoteEphemeral = message[..offset].ToArray();
        _symmetric.MixHash(_remoteEphemeral);

        if (_initiator)
        {
            // ee
            MixAgreement();

            // ekem1
            var sealedLength = _kem.CiphertextSize + TagSize;
            if (message.Length < offset + sealedLength)
                throw new NoiseException("Handshake message is too short for the KEM ciphertext.");
            var ciphertext = _symmetric.DecryptAndHash(message.Slice(offset, sealedLength));
            offset += sealedLength;
            _symmetric.MixKey(_kem.Decapsulate(_decapsulationKey, ciphertext));
            _decapsulationKey = null; // used once; forward secrecy rests on forgetting it
        }
        else
        {
            // e1
            var keyLength = _kem.EncapsulationKeySize;
            if (message.Length < offset + keyLength)
                throw new NoiseException("Handshake message is too short for the encapsulation key.");
            _remoteEncapsulationKey = _symmetric.DecryptAndHash(message.Slice(offset, keyLength)); // no key yet: in the clear
            offset += keyLength;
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

    /// <summary>
    /// Mixes the X25519 secret of the two ephemeral keys into the chaining key. An all-zero secret is what a
    /// low-order public key produces whatever the private key: it would add nothing while seeming to, so it is refused.
    /// </summary>
    private void MixAgreement()
    {
        byte[] secret;
        try
        {
            secret = _dh.Agree(_ephemeralPrivate!, _remoteEphemeral!);
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException)
        {
            // The provider refuses such a key itself; it is the same failure whoever notices it.
            throw new NoiseException("The peer's X25519 key gives an all-zero shared secret.");
        }

        if (secret.AsSpan().IndexOfAnyExcept((byte)0) < 0)
            throw new NoiseException("The peer's X25519 key gives an all-zero shared secret.");
        _symmetric.MixKey(secret);
        _ephemeralPrivate = null; // used once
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
