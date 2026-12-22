using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Crypto;

namespace Bareproof.Core.Jose;

/// <summary>A parsed JWT. Nothing in it is trusted until <see cref="Verify"/> returns true.</summary>
public sealed class SignedJwt
{
    private readonly byte[] _signedBytes; // The first two parts exactly as received.
    private readonly byte[] _signature;

    private SignedJwt(JsonElement header, JsonElement claims, byte[] signedBytes, byte[] signature)
    {
        Header = header;
        Claims = claims;
        _signedBytes = signedBytes;
        _signature = signature;
    }

    public JsonElement Header { get; }
    public JsonElement Claims { get; }

    /// <exception cref="MalformedJoseException"></exception>
    public static SignedJwt Parse(string compact, string requiredType, int maxChars)
    {
        if (compact is null || compact.Length > maxChars) throw new MalformedJoseException("The JWT is missing or too long.");
        // At most four parts, so that a text full of dots is not split into thousands.
        if (compact.Split('.', 4) is not [var headerPart, var claimsPart, var signaturePart]) throw new MalformedJoseException("A JWT must have three parts.");

        var header = StrictJson.ParseObject(Base64Url.Decode(headerPart), maxChars);
        if (StrictJson.Text(header, "alg") != Jwk.Algorithm) throw new MalformedJoseException("The JWT must use ML-DSA-65.");
        if (StrictJson.Text(header, "typ") != requiredType) throw new MalformedJoseException("The JWT has the wrong type.");
        if (header.TryGetProperty("crit", out _)) throw new MalformedJoseException("The JWT needs an unknown extension.");

        var claims = StrictJson.ParseObject(Base64Url.Decode(claimsPart), maxChars);
        return new SignedJwt(header, claims, Encoding.ASCII.GetBytes($"{headerPart}.{claimsPart}"), Base64Url.Decode(signaturePart));
    }

    public bool Verify(byte[] publicKey) => MlDsa.Verify(publicKey, _signedBytes, _signature);

    /// <summary>Adds typ and alg to the header.</summary>
    public static async Task<string> CreateAsync(ISigningKey key, string type, JsonObject extraHeader, JsonObject claims, CancellationToken ct = default)
    {
        var header = extraHeader.DeepClone().AsObject();
        header["typ"] = type;
        header["alg"] = Jwk.Algorithm;

        var signedText = $"{EncodeJson(header)}.{EncodeJson(claims)}";
        var signature = await key.SignAsync(Encoding.ASCII.GetBytes(signedText), ct).ConfigureAwait(false);
        return $"{signedText}.{Base64Url.Encode(signature)}";
    }

    private static string EncodeJson(JsonObject json) => Base64Url.Encode(Encoding.UTF8.GetBytes(json.ToJsonString()));
}
