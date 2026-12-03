using System.Security.Cryptography;
using CupriNet.Alembic;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Xunit;

namespace CupriNet.UnitTests;

/// <summary>
/// ML-KEM-1024 (FIPS 203). The known answers are from NIST's ACVP vectors (ACVP-Server, gen-val/json-files,
/// ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203, the first ML-KEM-1024 case of each). Keys and ciphertexts
/// are 1568 bytes, so the expected ones are held as their SHA-256.
/// </summary>
public class MlKemTests
{
    // keyGen tcId 51
    private const string KeyGenD = "7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114";
    private const string KeyGenZ = "ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0";
    private const string KeyGenEkSha256 = "0dd1df69dfe2385da4c63d10126fac981f52e36658bdc95e1c718c6a34294fc7";

    // encapsulation tcId 51
    private const string EncapEk =
        "1f83753849743b9400284a1e7847a144706f67597d06fbca0f416841b8c2ceb19ff5928dd1b1ae9ddc6ec0fbbe5c113d" +
        "612a9dc121b48185aa5e40411833426b41b75ea73114a625f7d8687059849e864cb7c07e97eb39d449823dca6cc0ec3e" +
        "4f734ab7401dec2553623a3065d7c0d8211ea250aa709a4c4f574d5b04c4ed66ccd8b32b09eb17d85004aa9634e19255" +
        "66bb051d83a5d7a03d71244dae4052e2d06af4c1b4b1360b17c6333bdaa9a0f198fa275c7003892e197ae5b55360c426" +
        "7ff317c1792bfc910f7ef4632458b5d30c78df02c312fc35ef4257da36877c83c3a2babf52bc120f6c4a962b2902932d" +
        "9e152457711bee4c700678059384353ea21463ba032a8b2491823a9591a4f3187e3ca6a9300ac7d350107854066c1b58" +
        "0cbbc5ef006de33057e39cae6148c99ab6588fc42b3a0c0d75e26325b72246f005d816ceee30c088292b062193c1b0ac" +
        "5ae1b63de53467192dca6c34276b730862b3114495f7b74ba6916275a18461d45e56b35e4bd5253ea24e02640374947b" +
        "08f6c9b7562ae141c8716bb0c4f00955e44023dbc73f98af25b34e821a04e5754070c26a0b3756cda20c5d3267e06869" +
        "80208eb0507e32722b6cf064eab932b9f593134500b221484baa282dd2112ac63758d2890f040b20b64803541e5715af" +
        "af9a110b516b27eba904a024baf827e8d263d92a86b8e06dda242f17b93c10fa083a1c3e427b03424006c31a093783c8" +
        "cd3875fe689c2a1cbf825a0ad4a20b45683bbf03537d49aa6004ce12c014799159e00534e980a3a4d2082090b4a0e878" +
        "780a1ba1e673c9b2a89c9a7c9ee692ce8434b7cc4e4d4438d3722922a35664b812ed1ac027ea80c4d87534d14ff6cbb3" +
        "419b3103453be6989e2796465a3922efe8a5a6741aef256c65a9129ce719c1f6c036737603d82945bcbb2ad2caa3a436" +
        "132382b4528c60e838f215b265e3c13e67961527bfa382aceaf2112a9040dfc406fbabced2b14aa5302757e26cd1a336" +
        "294a4423ac601c78c039236d58d3abf9871719c89282a2ac0e98cdc9c169c1e48b872bc2525c12f8110731493e969c70" +
        "6a9626bbf153b58aa57e02ba81653d8cb7c53a7327471343e963c115d78c7434cf22741b31e43295056fff996458ca3b" +
        "8b00ad4b2b2f5ea02d0a3c1f77ba6fa4bb28ce0b3a6f6665ed10980df05ac953c7dc708003073dc6f49e27b15234548e" +
        "78641a80379928372a09e107d8478c5b1a3f21c96a56658836656eb893793972cebd68642711bd5fa6647c7b12280695" +
        "9b967aef929d5ff5945eba3ed1497060360c4e4b764947079d0a4faaa19a223932d7824d5e8b0e5285c364769626f042" +
        "be38a8448a8342879e1a211b178769301a6882981e459cab239b924832bb69cb1c1cd95242630f5fc079c9661ef3a329" +
        "d413ac456499cb14219262171f8c873fa089673b9b92256de11714cd47902d69bf9deca6a03b64c7a2621c355be7383e" +
        "510b5bdb3723ed0b706c5234dc400b8cd8c08519680359a7fa669453d23b2b8c44ba049dd5b60ae4c8794c190e95d427" +
        "d44c6362f74fab5662ffda5e3c9b2d7e5b7d17822c6d720a0dea06bc541aa95bad36986373f2584b158c9dc900904a89" +
        "737c2a029c86acb563325088aef9346de4b7cd467b6ecac31c4bae9a9cbce96756fd8106b648709f5acb3f7a4130e692" +
        "71c432f6234aa3e08360232f36472df3a2161b04c152e4c23e853b45dc51a976841ec1b3ebc9ae5617028d015753342c" +
        "9013270a85b301d83306b6c52e772c331b62206a88d98b246696a89476b2ebf2cf4f22bd7ec861cb09614f5a35a59bc8" +
        "cdf833f39c73f2a346606065ba10628dd91a16ccb3e48973d9a38ae5e5309678372528c8e7500988f9bb43834d7a5415" +
        "a7030b9fca8075db48926179e2664853d595298b52b7f4426fac4ef76045ef82a99599b07aeb22ecdb803da220c1e274" +
        "987617a66365bb851e02810d23679f775cce26a18e9d8434e8755994040728a6559c259973831972b059f2f56dee5685" +
        "2e7700e56417ac905fc512c3dee2161e6bb979288d9719af3ebcca6e385f5d464b8e390f73fc5db1810a22bb5d0c42c4" +
        "46157c18c5ceaa63357f8024b18c3540e978125b4e3d1a9ab9223fa437887844b62361a55f3884cdf334ae13c8fbac4e" +
        "0b67105ce8982fd90c4718d818083e8711907c7eac3ac8f096a93cd49ef97d26";
    private const string EncapM = "0772afc48a26f9f9509eb2a0116e272c9c1d32225e10666c259d0fe3e3b189d4";
    private const string EncapCSha256 = "fe2241d556483b3fc5763ed197416380da66a91ebc0cadec91b1498a94f43da0";
    private const string EncapK = "007aecd6b1c6562157983764f89c0db5dfebcef26002d9f7f2209c1c3de912ca";

    [Fact]
    public void Sizes_AreMlKem1024()
    {
        var kem = CryptoSuites.Secure().Kem;
        Assert.Equal(1568, kem.EncapsulationKeySize);
        Assert.Equal(1568, kem.CiphertextSize);
        Assert.Equal(32, kem.SharedSecretSize);

        var (dk, ek) = kem.Generate();
        Assert.Equal(64, dk.Length); // the seed, d ‖ z
        Assert.Equal(1568, ek.Length);
    }

    [Fact]
    public void KeyGeneration_MatchesNistVector()
    {
        // The decapsulation key is the FIPS 203 seed d ‖ z.
        var seed = Convert.FromHexString(KeyGenD + KeyGenZ);
        var ek = CryptoSuites.Secure().Kem.DeriveEncapsulationKey(seed);
        Assert.Equal(KeyGenEkSha256, Convert.ToHexStringLower(SHA256.HashData(ek)));
    }

    [Fact]
    public void Encapsulation_MatchesNistVector()
    {
        var (ciphertext, secret) = Deterministic.Encapsulate(Convert.FromHexString(EncapEk), Convert.FromHexString(EncapM));
        Assert.Equal(EncapCSha256, Convert.ToHexStringLower(SHA256.HashData(ciphertext)));
        Assert.Equal(EncapK, Convert.ToHexStringLower(secret));
    }

    [Fact]
    public void EncapsulateThenDecapsulate_AgreeOnTheSecret()
    {
        var kem = CryptoSuites.Secure().Kem;
        var (dk, ek) = kem.Generate();

        var (ciphertext, secret) = kem.Encapsulate(ek);
        Assert.Equal(1568, ciphertext.Length);
        Assert.Equal(32, secret.Length);
        Assert.Equal(secret, kem.Decapsulate(dk, ciphertext));

        // Fresh randomness each time.
        var again = kem.Encapsulate(ek);
        Assert.NotEqual(ciphertext, again.Ciphertext);
        Assert.NotEqual(secret, again.SharedSecret);
    }

    [Fact]
    public void Decapsulate_OfATamperedCiphertext_YieldsADifferentSecret()
    {
        var kem = CryptoSuites.Secure().Kem;
        var (dk, ek) = kem.Generate();
        var (ciphertext, secret) = kem.Encapsulate(ek);

        ciphertext[100] ^= 0x01;

        // Implicit rejection: no error, just a secret the sender does not hold.
        Assert.NotEqual(secret, kem.Decapsulate(dk, ciphertext));
    }

    [Fact]
    public void Encapsulate_RejectsAMalformedKey()
    {
        var kem = CryptoSuites.Secure().Kem;
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(new byte[1567]));
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(new byte[1569]));

        // Right length, but every 12-bit coefficient is 0xFFF, above the modulus: FIPS 203 requires this be refused.
        var unreduced = new byte[1568];
        Array.Fill(unreduced, (byte)0xFF);
        Assert.Throws<ArgumentException>(() => kem.Encapsulate(unreduced));
    }

    [Fact]
    public void Decapsulate_RejectsWrongLengths()
    {
        var kem = CryptoSuites.Secure().Kem;
        var (dk, ek) = kem.Generate();
        var (ciphertext, _) = kem.Encapsulate(ek);

        Assert.Throws<ArgumentException>(() => kem.Decapsulate(dk, ciphertext.AsSpan(1)));
        Assert.Throws<ArgumentException>(() => kem.Decapsulate(dk.AsSpan(1), ciphertext));
    }

    [Fact]
    public void Simulacrum_DoesNotSupportEncapsulation()
    {
        Assert.Throws<NotSupportedException>(() => CryptoSuites.Simulacrum().Kem.Generate());
    }
}

/// <summary>ML-KEM-1024 encapsulation with chosen randomness, for known-answer tests.</summary>
internal static class Deterministic
{
    public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(byte[] encapsulationKey, byte[] m)
    {
        var parameters = MLKemParameters.ml_kem_1024;
        var encapsulator = new MLKemEncapsulator(parameters);
        encapsulator.Init(new ParametersWithRandom(MLKemPublicKeyParameters.FromEncoding(parameters, encapsulationKey), new FixedRandom(m)));
        var ciphertext = new byte[encapsulator.EncapsulationLength];
        var secret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return (ciphertext, secret);
    }

    /// <summary>Hands out exactly the bytes it was given, once.</summary>
    private sealed class FixedRandom(byte[] bytes) : SecureRandom
    {
        private int _used;

        public override void NextBytes(byte[] buffer) => NextBytes(buffer.AsSpan());

        public override void NextBytes(byte[] buffer, int offset, int length) => NextBytes(buffer.AsSpan(offset, length));

        public override void NextBytes(Span<byte> buffer)
        {
            if (_used + buffer.Length > bytes.Length)
                throw new InvalidOperationException("More randomness was asked for than the vector provides.");
            bytes.AsSpan(_used, buffer.Length).CopyTo(buffer);
            _used += buffer.Length;
        }
    }
}
