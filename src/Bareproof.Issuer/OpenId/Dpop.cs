using System.Security.Cryptography;
using System.Text;
using Bareproof.Core;
using Bareproof.Core.Jose;

namespace Bareproof.Issuer.OpenId;

/// <param name="KeyId">Hex thumbprint of the DPoP key.</param>
/// <param name="ExpiresAt">Until then its ID must stay marked as used.</param>
internal sealed record CheckedDpop(string KeyId, byte[] PublicKey, string Id, DateTimeOffset ExpiresAt);

/// <summary>Proof that the sender holds the key its tokens are tied to (RFC 9449).</summary>
internal static class Dpop
{
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(5);
    public const int MaxJwtChars = 16 * 1024;

    /// <summary>Checks all but whether the ID was used before.</summary>
    /// <param name="accessToken">Null on a token request.</param>
    public static CheckedDpop Check(IReadOnlyList<string> headers, string url, string? accessToken, int failureStatus, DateTimeOffset now)
    {
        if (headers is not [var compact]) throw Refuse("There must be one DPoP header.");
        SignedJwt jwt;
        byte[] publicKey;
        try
        {
            jwt = SignedJwt.Parse(compact, "dpop+jwt", MaxJwtChars);
            publicKey = Jwk.ToPublicKey(jwt.Header.TryGetProperty("jwk", out var jwk) ? jwk : throw Refuse("The DPoP proof has no key."));
        }
        catch (MalformedJoseException e)
        {
            throw Refuse($"The DPoP proof is malformed. {e.Message}");
        }

        if (!jwt.Verify(publicKey)) throw Refuse("The DPoP signature is wrong.");
        if (StrictJson.Text(jwt.Claims, "htm") != "POST") throw Refuse("The DPoP proof is for another method.");
        if (StrictJson.Text(jwt.Claims, "htu") != url) throw Refuse("The DPoP proof is for another address.");
        if (JsonFields.Time(jwt.Claims, "iat") is not { } issuedAt || !IsRecent(issuedAt, now)) throw Refuse("The DPoP proof is too old, or from the future.");
        if (StrictJson.Text(jwt.Claims, "jti") is not { Length: >= 1 and <= 128 } id) throw Refuse("The DPoP proof has no usable jti.");
        if (accessToken is not null && StrictJson.Text(jwt.Claims, "ath") != Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(accessToken))))
            throw Refuse("The DPoP proof is for another token.");

        return new CheckedDpop(Convert.ToHexString(Jwk.Thumbprint(publicKey)), publicKey, id, issuedAt + MaxAge);

        RefusedException Refuse(string detail) => new("invalid_dpop_proof", detail, failureStatus);
    }

    /// <summary>Within 5 minutes. A mark for something this old ends at exactly 5 minutes, so that instant is already too old.</summary>
    public static bool IsRecent(DateTimeOffset issuedAt, DateTimeOffset now) => now < issuedAt + MaxAge && issuedAt <= now + MaxAge;
}
