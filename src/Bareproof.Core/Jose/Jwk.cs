using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Crypto;

namespace Bareproof.Core.Jose;

/// <summary>ML-DSA-65 public keys as JSON (RFC 9964).</summary>
public static class Jwk
{
    internal const string Algorithm = "ML-DSA-65";
    private const string KeyType = "AKP";

    public static JsonObject FromPublicKey(byte[] publicKey)
    {
        MlDsa.RequirePublicKey(publicKey);
        return new JsonObject { ["kty"] = KeyType, ["alg"] = Algorithm, ["pub"] = Base64Url.Encode(publicKey) };
    }

    /// <summary>Ignores other fields, such as kid. Refuses a private key.</summary>
    /// <exception cref="MalformedJoseException"></exception>
    public static byte[] ToPublicKey(JsonElement jwk)
    {
        if (jwk.ValueKind != JsonValueKind.Object) throw new MalformedJoseException("The key is not an object.");
        if (jwk.TryGetProperty("priv", out _)) throw new MalformedJoseException("The key includes its private part.");
        if (StrictJson.Text(jwk, "kty") != KeyType || StrictJson.Text(jwk, "alg") != Algorithm)
            throw new MalformedJoseException("Not an ML-DSA-65 key.");

        var publicKey = Base64Url.Decode(StrictJson.Text(jwk, "pub") ?? throw new MalformedJoseException("The key has no pub."));
        return publicKey.Length == MlDsa.PublicKeySize ? publicKey : throw new MalformedJoseException("The key must be 1952 bytes.");
    }

    /// <summary>The RFC 7638 thumbprint.</summary>
    public static byte[] Thumbprint(byte[] publicKey)
    {
        MlDsa.RequirePublicKey(publicKey);
        return SHA256.HashData(Encoding.ASCII.GetBytes(
            $$"""{"alg":"{{Algorithm}}","kty":"{{KeyType}}","pub":"{{Base64Url.Encode(publicKey)}}"}"""));
    }
}
