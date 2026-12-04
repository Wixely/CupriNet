using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CupriNet.Alembic;

/// <summary>
/// AES-256-GCM in managed code, with no table lookup and no branch that depends on a key or on data. It is the
/// cipher for anywhere the CPU's AES instructions cannot be reached, a browser above all: a table-based AES there
/// leaks its key through cache timing to other code on the same machine.
///
/// <para>It produces exactly the bytes any other AES-256-GCM does, so which implementation a peer runs is not
/// visible on the wire and nothing is negotiated.</para>
///
/// <para><b>How it stays constant-time.</b> AES is bitsliced: four blocks are held as eight 64-bit words, one per
/// bit of a byte, and the S-box is the Boyar–Peralta circuit of ANDs and XORs over those words. GHASH multiplies
/// with integer multiplication over bits spread four apart, which is carry-less multiplication without a table.
/// That leans on one assumption: that the machine multiplies two 64-bit integers in a time that does not depend
/// on their values. It holds on every x86-64 and ARM64 processor, which is what WebAssembly runs on.</para>
/// </summary>
public sealed class ConstantTimeAes256Gcm : IAead
{
    private const int Rounds = 14;
    private const int BlockSize = 16;
    private const int BatchSize = 4 * BlockSize;
    private const int ScheduleWords = (Rounds + 1) * 8;

    public int KeySize => 32;
    public int NonceSize => 12;
    public int TagSize => 16;

    public byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        Check(key, nonce);

        Span<ulong> schedule = stackalloc ulong[ScheduleWords];
        Span<byte> first = stackalloc byte[BatchSize];
        try
        {
            ExpandKey(key, schedule);
            Begin(schedule, nonce, first);

            var output = new byte[plaintext.Length + TagSize];
            var ciphertext = output.AsSpan(0, plaintext.Length);
            Stream(schedule, nonce, first, plaintext, ciphertext);
            Authenticate(first, associatedData, ciphertext, output.AsSpan(plaintext.Length));
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(schedule));
            CryptographicOperations.ZeroMemory(first);
        }
    }

    public byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertextAndTag, ReadOnlySpan<byte> associatedData)
    {
        Check(key, nonce);
        if (ciphertextAndTag.Length < TagSize)
            return null;

        var ciphertext = ciphertextAndTag[..^TagSize];
        Span<ulong> schedule = stackalloc ulong[ScheduleWords];
        Span<byte> first = stackalloc byte[BatchSize];
        Span<byte> expected = stackalloc byte[BlockSize];
        try
        {
            ExpandKey(key, schedule);
            Begin(schedule, nonce, first);

            // The tag is checked before anything is decrypted, and compared in fixed time.
            Authenticate(first, associatedData, ciphertext, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, ciphertextAndTag[^TagSize..]))
                return null;

            var plaintext = new byte[ciphertext.Length];
            Stream(schedule, nonce, first, ciphertext, plaintext);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(schedule));
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    private void Check(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        // AES-256 only, and a 96-bit nonce only: GCM accepts other sizes, and each is a different, weaker mode.
        if (key.Length != KeySize)
            throw new ArgumentException($"AES-256-GCM key must be {KeySize} bytes.", nameof(key));
        if (nonce.Length != NonceSize)
            throw new ArgumentException($"AES-256-GCM nonce must be {NonceSize} bytes.", nameof(nonce));
    }

    // ---- GCM ------------------------------------------------------------------------------------------------

    /// <summary>
    /// Encrypts the first batch of four blocks: the zero block (which gives the GHASH key), counter 1 (which masks
    /// the tag), and counters 2 and 3, the first 32 bytes of keystream. One batch, so a short message costs one.
    /// </summary>
    private static void Begin(ReadOnlySpan<ulong> schedule, ReadOnlySpan<byte> nonce, Span<byte> first)
    {
        first.Clear();
        for (var i = 1; i < 4; i++)
            Counter(nonce, (uint)i, first.Slice(i * BlockSize, BlockSize));
        Encrypt4(schedule, first);
    }

    private static void Counter(ReadOnlySpan<byte> nonce, uint counter, Span<byte> block)
    {
        nonce.CopyTo(block);
        BinaryPrimitives.WriteUInt32BigEndian(block[12..], counter);
    }

    /// <summary>XORs <paramref name="input"/> with the keystream into <paramref name="output"/>.</summary>
    private static void Stream(
        ReadOnlySpan<ulong> schedule, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> first, ReadOnlySpan<byte> input, Span<byte> output)
    {
        var take = Math.Min(2 * BlockSize, input.Length);
        Xor(input[..take], first.Slice(2 * BlockSize, take), output);

        Span<byte> batch = stackalloc byte[BatchSize];
        var counter = 4u;
        for (var offset = take; offset < input.Length; offset += BatchSize)
        {
            for (var i = 0; i < 4; i++)
                Counter(nonce, counter++, batch.Slice(i * BlockSize, BlockSize));
            Encrypt4(schedule, batch);

            take = Math.Min(BatchSize, input.Length - offset);
            Xor(input.Slice(offset, take), batch[..take], output[offset..]);
        }

        CryptographicOperations.ZeroMemory(batch);
    }

    private static void Xor(ReadOnlySpan<byte> input, ReadOnlySpan<byte> keystream, Span<byte> output)
    {
        for (var i = 0; i < input.Length; i++)
            output[i] = (byte)(input[i] ^ keystream[i]);
    }

    /// <summary>Writes the tag: GHASH over the associated data, the ciphertext and their lengths, masked.</summary>
    private static void Authenticate(ReadOnlySpan<byte> first, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> ciphertext, Span<byte> tag)
    {
        var hash = new Ghash(first[..BlockSize]);
        hash.Absorb(associatedData);
        hash.Absorb(ciphertext);

        Span<byte> lengths = stackalloc byte[BlockSize];
        BinaryPrimitives.WriteUInt64BigEndian(lengths, (ulong)associatedData.Length * 8);
        BinaryPrimitives.WriteUInt64BigEndian(lengths[8..], (ulong)ciphertext.Length * 8);
        hash.Absorb(lengths);

        hash.Write(tag);
        var mask = first.Slice(BlockSize, BlockSize);
        for (var i = 0; i < BlockSize; i++)
            tag[i] ^= mask[i];
    }

    /// <summary>GHASH, with the multiplication in GF(2^128) done by integer multiplication and no table.</summary>
    private struct Ghash
    {
        private readonly ulong _h0, _h1, _h2, _h0r, _h1r, _h2r;
        private ulong _y0, _y1;

        public Ghash(ReadOnlySpan<byte> h)
        {
            _h1 = BinaryPrimitives.ReadUInt64BigEndian(h);
            _h0 = BinaryPrimitives.ReadUInt64BigEndian(h[8..]);
            _h0r = Reverse(_h0);
            _h1r = Reverse(_h1);
            _h2 = _h0 ^ _h1;
            _h2r = _h0r ^ _h1r;
        }

        /// <summary>Absorbs <paramref name="data"/>, the last block padded with zeros.</summary>
        public void Absorb(ReadOnlySpan<byte> data)
        {
            while (data.Length >= BlockSize)
            {
                Block(data);
                data = data[BlockSize..];
            }

            if (data.Length > 0)
            {
                Span<byte> padded = stackalloc byte[BlockSize];
                data.CopyTo(padded);
                Block(padded);
            }
        }

        public readonly void Write(Span<byte> output)
        {
            BinaryPrimitives.WriteUInt64BigEndian(output, _y1);
            BinaryPrimitives.WriteUInt64BigEndian(output[8..], _y0);
        }

        private void Block(ReadOnlySpan<byte> block)
        {
            var y1 = _y1 ^ BinaryPrimitives.ReadUInt64BigEndian(block);
            var y0 = _y0 ^ BinaryPrimitives.ReadUInt64BigEndian(block[8..]);

            // The 128 x 128 product by Karatsuba: three 64 x 64 products, each as a low half and, through
            // bit reversal, a high half.
            var y0r = Reverse(y0);
            var y1r = Reverse(y1);
            var y2 = y0 ^ y1;
            var y2r = y0r ^ y1r;

            var z0 = Multiply(y0, _h0);
            var z1 = Multiply(y1, _h1);
            var z2 = Multiply(y2, _h2);
            var z0h = Multiply(y0r, _h0r);
            var z1h = Multiply(y1r, _h1r);
            var z2h = Multiply(y2r, _h2r);
            z2 ^= z0 ^ z1;
            z2h ^= z0h ^ z1h;
            z0h = Reverse(z0h) >> 1;
            z1h = Reverse(z1h) >> 1;
            z2h = Reverse(z2h) >> 1;

            var v0 = z0;
            var v1 = z0h ^ z2;
            var v2 = z1 ^ z2h;
            var v3 = z1h;

            // GHASH numbers its bits the other way round, which puts the product one bit off.
            v3 = (v3 << 1) | (v2 >> 63);
            v2 = (v2 << 1) | (v1 >> 63);
            v1 = (v1 << 1) | (v0 >> 63);
            v0 <<= 1;

            // Reduce modulo x^128 + x^7 + x^2 + x + 1.
            v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
            v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
            v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
            v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);

            _y0 = v2;
            _y1 = v3;
        }

        /// <summary>
        /// The low 64 bits of the carry-less product. Each operand is split into four words holding every fourth
        /// bit; with three clear bits between them, the carries of an integer multiplication never reach the next
        /// bit that counts, and are masked away.
        /// </summary>
        private static ulong Multiply(ulong x, ulong y)
        {
            const ulong M0 = 0x1111111111111111, M1 = 0x2222222222222222, M2 = 0x4444444444444444, M3 = 0x8888888888888888;
            ulong x0 = x & M0, x1 = x & M1, x2 = x & M2, x3 = x & M3;
            ulong y0 = y & M0, y1 = y & M1, y2 = y & M2, y3 = y & M3;

            var z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
            var z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
            var z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
            var z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
            return (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3);
        }

        private static ulong Reverse(ulong x)
        {
            x = ((x & 0x5555555555555555) << 1) | ((x >> 1) & 0x5555555555555555);
            x = ((x & 0x3333333333333333) << 2) | ((x >> 2) & 0x3333333333333333);
            x = ((x & 0x0F0F0F0F0F0F0F0F) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0F);
            return BinaryPrimitives.ReverseEndianness(x);
        }
    }

    // ---- AES, bitsliced -------------------------------------------------------------------------------------
    //
    // Four blocks are held as eight words q[0..7]. q[b] holds bit b of every byte, and the byte at row r, column c
    // of block k sits at bit r*16 + c*4 + k. So each 16 bits of a word are one row of the state, each 4 bits of
    // that are one column, and ShiftRows and MixColumns are rotations.

    /// <summary>Expands a 256-bit key into fifteen round keys, each already in bitsliced form.</summary>
    private static void ExpandKey(ReadOnlySpan<byte> key, Span<ulong> schedule)
    {
        Span<uint> words = stackalloc uint[4 * (Rounds + 1)];
        Span<byte> batch = stackalloc byte[BatchSize];
        Span<ulong> q = stackalloc ulong[8];

        for (var i = 0; i < 8; i++)
            words[i] = BinaryPrimitives.ReadUInt32BigEndian(key[(4 * i)..]);

        var rcon = 1u;
        for (var i = 8; i < words.Length; i++)
        {
            var temp = words[i - 1];
            if (i % 8 == 0)
            {
                temp = SubWord(BitOperations.RotateLeft(temp, 8), batch, q) ^ (rcon << 24);
                rcon <<= 1;
            }
            else if (i % 8 == 4)
            {
                temp = SubWord(temp, batch, q);
            }

            words[i] = words[i - 8] ^ temp;
        }

        for (var round = 0; round <= Rounds; round++)
        {
            // The same round key under each of the four blocks.
            for (var i = 0; i < 16; i++)
                BinaryPrimitives.WriteUInt32BigEndian(batch[(4 * i)..], words[4 * round + (i & 3)]);
            Load(batch, schedule.Slice(8 * round, 8));
        }

        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(words));
        CryptographicOperations.ZeroMemory(batch);
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(q));
    }

    /// <summary>The S-box over the four bytes of a word, through the same circuit the rounds use.</summary>
    private static uint SubWord(uint word, Span<byte> batch, Span<ulong> q)
    {
        batch.Clear();
        BinaryPrimitives.WriteUInt32BigEndian(batch, word);
        Load(batch, q);
        SubBytes(q);
        Store(q, batch);
        return BinaryPrimitives.ReadUInt32BigEndian(batch);
    }

    /// <summary>Encrypts four blocks in place.</summary>
    private static void Encrypt4(ReadOnlySpan<ulong> schedule, Span<byte> blocks)
    {
        Span<ulong> q = stackalloc ulong[8];
        Load(blocks, q);
        AddRoundKey(q, schedule);

        for (var round = 1; round < Rounds; round++)
        {
            SubBytes(q);
            ShiftRows(q);
            MixColumns(q);
            AddRoundKey(q, schedule[(8 * round)..]);
        }

        SubBytes(q);
        ShiftRows(q);
        AddRoundKey(q, schedule[(8 * Rounds)..]);

        Store(q, blocks);
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(q));
    }

    private static void Load(ReadOnlySpan<byte> blocks, Span<ulong> q)
    {
        // Word j, byte p takes the byte at row p/2, column (p%2)*2 + j/4 of block j%4. Transposing each byte's
        // eight bits across the eight words then leaves that byte's bit b in word b, at bit p*8 + j, which is
        // row*16 + column*4 + block.
        for (var j = 0; j < 8; j++)
        {
            var block = (j & 3) * BlockSize;
            var w = 0UL;
            for (var p = 0; p < 8; p++)
            {
                var column = ((p & 1) << 1) | (j >> 2);
                w |= (ulong)blocks[block + column * 4 + (p >> 1)] << (8 * p);
            }

            q[j] = w;
        }

        Transpose(q);
    }

    private static void Store(Span<ulong> q, Span<byte> blocks)
    {
        Transpose(q);
        for (var j = 0; j < 8; j++)
        {
            var block = (j & 3) * BlockSize;
            var w = q[j];
            for (var p = 0; p < 8; p++)
            {
                var column = ((p & 1) << 1) | (j >> 2);
                blocks[block + column * 4 + (p >> 1)] = (byte)(w >> (8 * p));
            }
        }
    }

    /// <summary>
    /// Transposes the 8 x 8 bits that the eight words hold at each byte position, so that bit b of word j becomes
    /// bit j of word b. It is its own inverse.
    /// </summary>
    private static void Transpose(Span<ulong> q)
    {
        Swap(ref q[0], ref q[1], 0x5555555555555555, 1);
        Swap(ref q[2], ref q[3], 0x5555555555555555, 1);
        Swap(ref q[4], ref q[5], 0x5555555555555555, 1);
        Swap(ref q[6], ref q[7], 0x5555555555555555, 1);

        Swap(ref q[0], ref q[2], 0x3333333333333333, 2);
        Swap(ref q[1], ref q[3], 0x3333333333333333, 2);
        Swap(ref q[4], ref q[6], 0x3333333333333333, 2);
        Swap(ref q[5], ref q[7], 0x3333333333333333, 2);

        Swap(ref q[0], ref q[4], 0x0F0F0F0F0F0F0F0F, 4);
        Swap(ref q[1], ref q[5], 0x0F0F0F0F0F0F0F0F, 4);
        Swap(ref q[2], ref q[6], 0x0F0F0F0F0F0F0F0F, 4);
        Swap(ref q[3], ref q[7], 0x0F0F0F0F0F0F0F0F, 4);
    }

    private static void Swap(ref ulong x, ref ulong y, ulong low, int shift)
    {
        ulong a = x, b = y;
        x = (a & low) | ((b & low) << shift);
        y = ((a & ~low) >> shift) | (b & ~low);
    }

    private static void AddRoundKey(Span<ulong> q, ReadOnlySpan<ulong> roundKey)
    {
        for (var i = 0; i < 8; i++)
            q[i] ^= roundKey[i];
    }

    private static void ShiftRows(Span<ulong> q)
    {
        // Row r moves r columns to the left: its 16 bits rotate right by 4r.
        for (var i = 0; i < 8; i++)
        {
            var x = q[i];
            q[i] = (x & 0x000000000000FFFF)
                | ((x & 0x00000000FFF00000) >> 4) | ((x & 0x00000000000F0000) << 12)
                | ((x & 0x0000FF0000000000) >> 8) | ((x & 0x000000FF00000000) << 8)
                | ((x & 0xF000000000000000) >> 12) | ((x & 0x0FFF000000000000) << 4);
        }
    }

    private static void MixColumns(Span<ulong> q)
    {
        // Each byte becomes 2a ^ 3b ^ c ^ d, where b, c and d are the bytes one, two and three rows below it in
        // its column: 2(a ^ b) ^ b ^ c ^ d. The row below is 16 bits up, so it is a rotation.
        ulong a0 = q[0], a1 = q[1], a2 = q[2], a3 = q[3], a4 = q[4], a5 = q[5], a6 = q[6], a7 = q[7];
        ulong b0 = BitOperations.RotateRight(a0, 16), b1 = BitOperations.RotateRight(a1, 16),
            b2 = BitOperations.RotateRight(a2, 16), b3 = BitOperations.RotateRight(a3, 16),
            b4 = BitOperations.RotateRight(a4, 16), b5 = BitOperations.RotateRight(a5, 16),
            b6 = BitOperations.RotateRight(a6, 16), b7 = BitOperations.RotateRight(a7, 16);
        ulong t0 = a0 ^ b0, t1 = a1 ^ b1, t2 = a2 ^ b2, t3 = a3 ^ b3, t4 = a4 ^ b4, t5 = a5 ^ b5, t6 = a6 ^ b6, t7 = a7 ^ b7;

        // Doubling in GF(2^8) moves every bit up one and folds the top bit back in as 0x1B.
        q[0] = t7 ^ b0 ^ Below(a0);
        q[1] = t0 ^ t7 ^ b1 ^ Below(a1);
        q[2] = t1 ^ b2 ^ Below(a2);
        q[3] = t2 ^ t7 ^ b3 ^ Below(a3);
        q[4] = t3 ^ t7 ^ b4 ^ Below(a4);
        q[5] = t4 ^ b5 ^ Below(a5);
        q[6] = t5 ^ b6 ^ Below(a6);
        q[7] = t6 ^ b7 ^ Below(a7);

        static ulong Below(ulong a) => BitOperations.RotateRight(a, 32) ^ BitOperations.RotateRight(a, 48);
    }

    /// <summary>
    /// The S-box as a circuit: Boyar and Peralta's, 113 gates, the form BearSSL uses. x0 is the top bit of a byte.
    /// </summary>
    private static void SubBytes(Span<ulong> q)
    {
        ulong x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];

        // Top linear layer.
        var y14 = x3 ^ x5;
        var y13 = x0 ^ x6;
        var y9 = x0 ^ x3;
        var y8 = x0 ^ x5;
        var t0 = x1 ^ x2;
        var y1 = t0 ^ x7;
        var y4 = y1 ^ x3;
        var y12 = y13 ^ y14;
        var y2 = y1 ^ x0;
        var y5 = y1 ^ x6;
        var y3 = y5 ^ y8;
        var t1 = x4 ^ y12;
        var y15 = t1 ^ x5;
        var y20 = t1 ^ x1;
        var y6 = y15 ^ x7;
        var y10 = y15 ^ t0;
        var y11 = y20 ^ y9;
        var y7 = x7 ^ y11;
        var y17 = y10 ^ y11;
        var y19 = y10 ^ y8;
        var y16 = t0 ^ y11;
        var y21 = y13 ^ y16;
        var y18 = x0 ^ y16;

        // Non-linear layer.
        var t2 = y12 & y15;
        var t3 = y3 & y6;
        var t4 = t3 ^ t2;
        var t5 = y4 & x7;
        var t6 = t5 ^ t2;
        var t7 = y13 & y16;
        var t8 = y5 & y1;
        var t9 = t8 ^ t7;
        var t10 = y2 & y7;
        var t11 = t10 ^ t7;
        var t12 = y9 & y11;
        var t13 = y14 & y17;
        var t14 = t13 ^ t12;
        var t15 = y8 & y10;
        var t16 = t15 ^ t12;
        var t17 = t4 ^ t14;
        var t18 = t6 ^ t16;
        var t19 = t9 ^ t14;
        var t20 = t11 ^ t16;
        var t21 = t17 ^ y20;
        var t22 = t18 ^ y19;
        var t23 = t19 ^ y21;
        var t24 = t20 ^ y18;

        var t25 = t21 ^ t22;
        var t26 = t21 & t23;
        var t27 = t24 ^ t26;
        var t28 = t25 & t27;
        var t29 = t28 ^ t22;
        var t30 = t23 ^ t24;
        var t31 = t22 ^ t26;
        var t32 = t31 & t30;
        var t33 = t32 ^ t24;
        var t34 = t23 ^ t33;
        var t35 = t27 ^ t33;
        var t36 = t24 & t35;
        var t37 = t36 ^ t34;
        var t38 = t27 ^ t36;
        var t39 = t29 & t38;
        var t40 = t25 ^ t39;

        var t41 = t40 ^ t37;
        var t42 = t29 ^ t33;
        var t43 = t29 ^ t40;
        var t44 = t33 ^ t37;
        var t45 = t42 ^ t41;
        var z0 = t44 & y15;
        var z1 = t37 & y6;
        var z2 = t33 & x7;
        var z3 = t43 & y16;
        var z4 = t40 & y1;
        var z5 = t29 & y7;
        var z6 = t42 & y11;
        var z7 = t45 & y17;
        var z8 = t41 & y10;
        var z9 = t44 & y12;
        var z10 = t37 & y3;
        var z11 = t33 & y4;
        var z12 = t43 & y13;
        var z13 = t40 & y5;
        var z14 = t29 & y2;
        var z15 = t42 & y9;
        var z16 = t45 & y14;
        var z17 = t41 & y8;

        // Bottom linear layer.
        var t46 = z15 ^ z16;
        var t47 = z10 ^ z11;
        var t48 = z5 ^ z13;
        var t49 = z9 ^ z10;
        var t50 = z2 ^ z12;
        var t51 = z2 ^ z5;
        var t52 = z7 ^ z8;
        var t53 = z0 ^ z3;
        var t54 = z6 ^ z7;
        var t55 = z16 ^ z17;
        var t56 = z12 ^ t48;
        var t57 = t50 ^ t53;
        var t58 = z4 ^ t46;
        var t59 = z3 ^ t54;
        var t60 = t46 ^ t57;
        var t61 = z14 ^ t57;
        var t62 = t52 ^ t58;
        var t63 = t49 ^ t58;
        var t64 = z4 ^ t59;
        var t65 = t61 ^ t62;
        var t66 = z1 ^ t63;
        var s0 = t59 ^ t63;
        var s6 = t56 ^ ~t62;
        var s7 = t48 ^ ~t60;
        var t67 = t64 ^ t65;
        var s3 = t53 ^ t66;
        var s4 = t51 ^ t66;
        var s5 = t47 ^ t65;
        var s1 = t64 ^ ~s3;
        var s2 = t55 ^ ~t67;

        q[7] = s0;
        q[6] = s1;
        q[5] = s2;
        q[4] = s3;
        q[3] = s4;
        q[2] = s5;
        q[1] = s6;
        q[0] = s7;
    }
}
