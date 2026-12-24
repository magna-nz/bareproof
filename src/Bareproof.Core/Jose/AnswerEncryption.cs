using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto.Agreement.Kdf;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Bareproof.Core.Jose;

/// <summary>A key pair for one request. Never log it.</summary>
public sealed record AnswerKey(JsonObject PublicJwk, byte[] PrivateKeyPkcs8);

/// <summary>Encrypted answers: ECDH-ES on P-256 with A256GCM, and nothing else.</summary>
public static class AnswerEncryption
{
    private const string KeyType = "EC";
    private const string Curve = "P-256";
    private const string Algorithm = "ECDH-ES";
    private const string ContentEncryption = "A256GCM";
    private const int CoordinateSize = 32;
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeyIdSize = 32;

    private static readonly Org.BouncyCastle.Math.EC.ECCurve P256 = NistNamedCurves.GetByName(Curve).Curve;

    /// <summary>A new key pair. The private key is PKCS#8.</summary>
    public static AnswerKey CreateKey()
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var jwk = ToJwk(key.ExportParameters(includePrivateParameters: false).Q);
        jwk["use"] = "enc";
        jwk["alg"] = Algorithm;
        jwk["kid"] = Base64Url.Encode(RandomNumberGenerator.GetBytes(KeyIdSize));
        return new AnswerKey(jwk, key.ExportPkcs8PrivateKey());
    }

    /// <summary>The RFC 7638 thumbprint.</summary>
    /// <exception cref="MalformedJoseException">Not a public P-256 key.</exception>
    public static byte[] Thumbprint(JsonElement publicJwk)
    {
        var point = ReadPoint(publicJwk);
        return SHA256.HashData(Encoding.ASCII.GetBytes(
            $$"""{"crv":"{{Curve}}","kty":"{{KeyType}}","x":"{{Base64Url.Encode(point.X)}}","y":"{{Base64Url.Encode(point.Y)}}"}"""));
    }

    /// <exception cref="MalformedJoseException">Not a key that section 7 allows.</exception>
    public static string Encrypt(JsonElement publicJwk, ReadOnlySpan<byte> plaintext)
    {
        var recipient = ReadPoint(publicJwk);
        if (StrictJson.Text(publicJwk, "alg") != Algorithm) throw new MalformedJoseException("The key is for another algorithm.");
        if (publicJwk.TryGetProperty("use", out _) && StrictJson.Text(publicJwk, "use") != "enc") throw new MalformedJoseException("The key is not for encryption.");
        if (StrictJson.Text(publicJwk, "kid") is not { Length: > 0 } keyId) throw new MalformedJoseException("The key has no kid.");

        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256); // Never reused, so the content key is new each time too.
        var header = new JsonObject
        {
            ["alg"] = Algorithm,
            ["enc"] = ContentEncryption,
            ["kid"] = keyId,
            ["epk"] = ToJwk(ephemeral.ExportParameters(includePrivateParameters: false).Q),
        };
        var headerPart = Base64Url.Encode(Encoding.UTF8.GetBytes(header.ToJsonString()));

        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];
        var contentKey = AgreeKey(ephemeral, recipient, [], []);
        try
        {
            using var aes = new AesGcm(contentKey, TagSize);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, Encoding.ASCII.GetBytes(headerPart));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
        }
        return $"{headerPart}..{Base64Url.Encode(nonce)}.{Base64Url.Encode(ciphertext)}.{Base64Url.Encode(tag)}";
    }

    /// <exception cref="MalformedJoseException">Anything is wrong. The reason never depends on the plaintext.</exception>
    public static byte[] Decrypt(byte[] privateKeyPkcs8, string expectedKeyId, string compactJwe, int maxChars)
    {
        try
        {
            return DecryptCore(privateKeyPkcs8, expectedKeyId, compactJwe, maxChars);
        }
        catch (Exception)
        {
            // One message and no inner exception, so that a sender cannot learn which check failed.
            throw new MalformedJoseException("The answer could not be decrypted.");
        }
    }

    /// <summary>For health checks. Encrypts a fixed text to a new key and decrypts it again.</summary>
    /// <remarks>Unlike <see cref="Decrypt"/> it throws the real reason, because no sender has any part in it.</remarks>
    internal static void CheckWorks()
    {
        var text = "Bareproof health check."u8;
        var key = CreateKey();
        using var jwk = JsonDocument.Parse(key.PublicJwk.ToJsonString());
        var decrypted = DecryptCore(key.PrivateKeyPkcs8, key.PublicJwk["kid"]!.GetValue<string>(), Encrypt(jwk.RootElement, text), 1024);
        if (!text.SequenceEqual(decrypted)) throw new CryptographicException("Encryption does not give back the same text.");
    }

    private static byte[] DecryptCore(byte[] privateKeyPkcs8, string expectedKeyId, string compactJwe, int maxChars)
    {
        Require(compactJwe.Length <= maxChars);
        // At most six parts, so that a text full of dots is not split into thousands.
        var parts = compactJwe.Split('.', 6);
        Require(parts.Length == 5);
        Require(parts[1].Length == 0); // Direct key agreement sends no encrypted key.

        var header = StrictJson.ParseObject(Base64Url.Decode(parts[0]), maxChars);
        Require(StrictJson.Text(header, "alg") == Algorithm);
        Require(StrictJson.Text(header, "enc") == ContentEncryption);
        Require(!string.IsNullOrEmpty(expectedKeyId) && StrictJson.Text(header, "kid") == expectedKeyId);
        Require(!header.TryGetProperty("zip", out _));
        Require(!header.TryGetProperty("crit", out _));
        var sender = ReadPoint(header.GetProperty("epk"));
        var partyU = PartyInfo(header, "apu");
        var partyV = PartyInfo(header, "apv");

        var nonce = Base64Url.Decode(parts[2]);
        var ciphertext = Base64Url.Decode(parts[3]);
        var tag = Base64Url.Decode(parts[4]);
        Require(nonce.Length == NonceSize);
        Require(tag.Length == TagSize); // A shorter tag would be easier to guess.

        using var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(privateKeyPkcs8, out _);
        var contentKey = AgreeKey(key, sender, partyU, partyV);
        try
        {
            var plaintext = new byte[ciphertext.Length];
            using var aes = new AesGcm(contentKey, TagSize);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, Encoding.ASCII.GetBytes(parts[0]));
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    private static byte[] AgreeKey(ECDiffieHellman mine, ECPoint theirs, byte[] partyU, byte[] partyV)
    {
        using var other = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = theirs });
        using var otherPublic = other.PublicKey;
        var shared = mine.DeriveRawSecretAgreement(otherPublic);
        try
        {
            return DeriveKey(shared, ContentEncryption, partyU, partyV, KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    /// <summary>The Concat KDF inputs of RFC 7518 section 4.6.2.</summary>
    internal static byte[] DeriveKey(byte[] shared, string algorithm, byte[] partyU, byte[] partyV, int keySize)
    {
        var keyBits = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(keyBits, keySize * 8);
        byte[] otherInfo = [.. WithLength(Encoding.ASCII.GetBytes(algorithm)), .. WithLength(partyU), .. WithLength(partyV), .. keyBits];

        var kdf = new ConcatenationKdfGenerator(new Sha256Digest());
        kdf.Init(new KdfParameters(shared, otherInfo));
        var key = new byte[keySize];
        kdf.GenerateBytes(key, 0, key.Length);
        return key;
    }

    private static byte[] WithLength(byte[] data)
    {
        var length = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, data.Length);
        return [.. length, .. data];
    }

    /// <summary>Reads a public key and checks that it is a point on P-256, so that a false one cannot reveal our private key.</summary>
    private static ECPoint ReadPoint(JsonElement jwk)
    {
        if (jwk.ValueKind != JsonValueKind.Object) throw new MalformedJoseException("The key is not an object.");
        if (jwk.TryGetProperty("d", out _)) throw new MalformedJoseException("The key includes its private part.");
        if (StrictJson.Text(jwk, "kty") != KeyType || StrictJson.Text(jwk, "crv") != Curve) throw new MalformedJoseException("Not a P-256 key.");

        var point = new ECPoint { X = Coordinate(jwk, "x"), Y = Coordinate(jwk, "y") };
        try
        {
            P256.ValidatePoint(new BigInteger(1, point.X), new BigInteger(1, point.Y));
        }
        catch (ArgumentException)
        {
            throw new MalformedJoseException("The key is not on the curve.");
        }
        return point;
    }

    private static byte[] Coordinate(JsonElement jwk, string name)
    {
        var value = Base64Url.Decode(StrictJson.Text(jwk, name) ?? throw new MalformedJoseException($"The key has no {name}."));
        return value.Length == CoordinateSize ? value : throw new MalformedJoseException($"{name} must be 32 bytes.");
    }

    private static byte[] PartyInfo(JsonElement header, string name)
    {
        if (!header.TryGetProperty(name, out _)) return [];
        return Base64Url.Decode(StrictJson.Text(header, name) ?? throw new MalformedJoseException($"{name} is not text."));
    }

    private static JsonObject ToJwk(ECPoint point) => new()
    {
        ["kty"] = KeyType,
        ["crv"] = Curve,
        ["x"] = Base64Url.Encode(point.X),
        ["y"] = Base64Url.Encode(point.Y),
    };

    private static void Require(bool condition)
    {
        if (!condition) throw new MalformedJoseException("Not an answer that section 7 allows.");
    }
}
