using System.Buffers.Binary;
using System.Text;
using CupriNet.Alembic;

namespace CupriNet.Noise;

/// <summary>Thrown when a Noise handshake or transport operation fails.</summary>
public sealed class NoiseException(string message) : Exception(message);

/// <summary>The cipher and hash a Noise handshake runs on.</summary>
public enum NoiseCiphers
{
    /// <summary>ChaCha20-Poly1305 with SHA-256.</summary>
    ChaChaPolySha256,

    /// <summary>AES-256-GCM with SHA-512.</summary>
    AesGcmSha512,
}

/// <summary>The suite primitives behind one <see cref="NoiseCiphers"/> choice, and the names Noise gives them.</summary>
internal sealed class NoiseAlgorithms
{
    private readonly IHashProvider _hash;
    private readonly bool _sha512;

    private NoiseAlgorithms(ICryptoSuite suite, bool aesGcmSha512)
    {
        _hash = suite.Hash;
        _sha512 = aesGcmSha512;
        Aead = aesGcmSha512 ? suite.Aead : suite.ChaCha20Poly1305;
        Kdf = aesGcmSha512 ? suite.Kdf512 : suite.Kdf256;
    }

    public IAead Aead { get; }

    public IKdf Kdf { get; }

    public int HashLen => _sha512 ? 64 : 32;

    /// <summary>The cipher and hash parts of a protocol name, e.g. <c>AESGCM_SHA512</c>.</summary>
    public string Name => _sha512 ? "AESGCM_SHA512" : "ChaChaPoly_SHA256";

    /// <summary>
    /// The nonce carries a 64-bit counter after 4 zero bytes. Noise writes it big-endian for AESGCM and
    /// little-endian for ChaChaPoly.
    /// </summary>
    public bool BigEndianNonce => _sha512;

    public byte[] Hash(ReadOnlySpan<byte> data) => _sha512 ? _hash.Sha512(data) : _hash.Sha256(data);

    public static NoiseAlgorithms For(ICryptoSuite suite, NoiseCiphers ciphers) => ciphers switch
    {
        NoiseCiphers.ChaChaPolySha256 => new NoiseAlgorithms(suite, aesGcmSha512: false),
        NoiseCiphers.AesGcmSha512 => new NoiseAlgorithms(suite, aesGcmSha512: true),
        _ => throw new ArgumentOutOfRangeException(nameof(ciphers)),
    };
}

/// <summary>
/// A Noise CipherState: an AEAD key plus a 64-bit message counter. The nonce is 4 zero bytes followed by the
/// counter, in the byte order the cipher's Noise definition gives. Before a key is set, encrypt/decrypt are the
/// identity (plaintext passes through), as the spec requires.
/// </summary>
public sealed class NoiseCipherState
{
    private readonly IAead _aead;
    private readonly bool _bigEndianNonce;
    private byte[]? _key;
    private ulong _nonce;

    internal NoiseCipherState(NoiseAlgorithms algorithms)
    {
        _aead = algorithms.Aead;
        _bigEndianNonce = algorithms.BigEndianNonce;
    }

    public bool HasKey => _key is not null;

    internal void InitializeKey(byte[] key)
    {
        _key = key;
        _nonce = 0;
    }

    public byte[] EncryptWithAd(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> plaintext)
    {
        if (_key is null)
            return plaintext.ToArray();
        // Noise spec: the maximum nonce value must never be used to encrypt (would force nonce reuse).
        if (_nonce == ulong.MaxValue)
            throw new NoiseException("Noise nonce exhausted; the session must be re-keyed.");
        var result = _aead.Seal(_key, Nonce(_nonce), plaintext, associatedData);
        _nonce++;
        return result;
    }

    public byte[] DecryptWithAd(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext)
    {
        if (_key is null)
            return ciphertext.ToArray();
        if (_nonce == ulong.MaxValue)
            throw new NoiseException("Noise nonce exhausted; the session must be re-keyed.");
        var result = _aead.Open(_key, Nonce(_nonce), ciphertext, associatedData)
                     ?? throw new NoiseException("Noise decryption failed (authentication).");
        _nonce++;
        return result;
    }

    private byte[] Nonce(ulong counter)
    {
        var nonce = new byte[12]; // first 4 bytes are zero
        if (_bigEndianNonce)
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), counter);
        else
            BinaryPrimitives.WriteUInt64LittleEndian(nonce.AsSpan(4), counter);
        return nonce;
    }
}

/// <summary>
/// A Noise SymmetricState: the chaining key and running transcript hash, plus the current CipherState.
/// Implements MixKey/MixHash/EncryptAndHash/DecryptAndHash/Split over the chosen HKDF, hash, and AEAD.
/// </summary>
internal sealed class NoiseSymmetricState
{
    /// <summary>Cipher keys are 32 bytes whatever the hash: a 64-byte HKDF output is truncated (Noise §5.2).</summary>
    private const int KeyLen = 32;

    private readonly NoiseAlgorithms _algorithms;
    private readonly NoiseCipherState _cipher;
    private byte[] _chainingKey;
    private byte[] _hash;

    public NoiseSymmetricState(NoiseAlgorithms algorithms, string protocolName)
    {
        _algorithms = algorithms;
        _cipher = new NoiseCipherState(algorithms);

        var name = Encoding.ASCII.GetBytes(protocolName);
        if (name.Length <= algorithms.HashLen)
        {
            _hash = new byte[algorithms.HashLen];
            name.CopyTo(_hash, 0);
        }
        else
        {
            _hash = algorithms.Hash(name);
        }

        _chainingKey = (byte[])_hash.Clone();
    }

    public bool HasKey => _cipher.HasKey;

    public byte[] HandshakeHash => _hash;

    public void MixKey(ReadOnlySpan<byte> inputKeyMaterial)
    {
        var output = Hkdf(_chainingKey, inputKeyMaterial, 2);
        _chainingKey = output[0];
        _cipher.InitializeKey(output[1][..KeyLen]);
    }

    public void MixHash(ReadOnlySpan<byte> data)
    {
        var buffer = new byte[_hash.Length + data.Length];
        _hash.CopyTo(buffer, 0);
        data.CopyTo(buffer.AsSpan(_hash.Length));
        _hash = _algorithms.Hash(buffer);
    }

    public byte[] EncryptAndHash(ReadOnlySpan<byte> plaintext)
    {
        var ciphertext = _cipher.EncryptWithAd(_hash, plaintext);
        MixHash(ciphertext);
        return ciphertext;
    }

    public byte[] DecryptAndHash(ReadOnlySpan<byte> ciphertext)
    {
        var plaintext = _cipher.DecryptWithAd(_hash, ciphertext);
        MixHash(ciphertext);
        return plaintext;
    }

    public (NoiseCipherState First, NoiseCipherState Second) Split()
    {
        var output = Hkdf(_chainingKey, ReadOnlySpan<byte>.Empty, 2);
        var first = new NoiseCipherState(_algorithms);
        var second = new NoiseCipherState(_algorithms);
        first.InitializeKey(output[0][..KeyLen]);
        second.InitializeKey(output[1][..KeyLen]);
        return (first, second);
    }

    // Noise HKDF(chaining_key, input_key_material, num_outputs): salt = chaining_key, ikm = input,
    // info = empty; take the first num_outputs HASHLEN-byte blocks.
    private byte[][] Hkdf(byte[] chainingKey, ReadOnlySpan<byte> inputKeyMaterial, int outputs)
    {
        var hashLen = _algorithms.HashLen;
        var okm = _algorithms.Kdf.DeriveKey(inputKeyMaterial, chainingKey, ReadOnlySpan<byte>.Empty, outputs * hashLen);
        var result = new byte[outputs][];
        for (var i = 0; i < outputs; i++)
            result[i] = okm.AsSpan(i * hashLen, hashLen).ToArray();
        return result;
    }
}
