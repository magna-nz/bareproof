using System.Text.Json;
using System.Web;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;

namespace Bareproof.Testing;

internal sealed record AskedFact(string Id, MdocClaim Claim);

/// <summary>A site's request, after every check that needs no user.</summary>
/// <param name="Groups">Any one of these is enough.</param>
/// <param name="EncryptionKey">Null if the site asked for an answer that is not encrypted.</param>
internal sealed record SiteRequest(string ClientId, string Host, string ResponseUri, string Nonce, string State, IReadOnlyList<AskedFact[]> Groups, JsonElement? EncryptionKey, DateTimeOffset ExpiresAt)
{
    private const string ClientIdPrefix = "x509_san_dns:";
    private const string Audience = "https://self-issued.me/v2";
    private const string Type = "oauth-authz-req+jwt";
    private const int MaxFacts = 8;
    private const int CoseAlgorithm = -49;
    private const string Where = "The request";
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    public byte[] SessionTranscript() =>
        Core.Mdoc.SessionTranscript.ForRedirect(ClientId, Nonce, EncryptionKey is { } key ? AnswerEncryption.Thumbprint(key) : null, ResponseUri);

    public static async Task<SiteRequest> FetchAsync(WalletHttp http, string link, TimeProvider clock, CancellationToken ct)
    {
        var query = ReadLink(link, "openid4vp");
        var clientId = query["client_id"] ?? throw Json.Refuse("The link has no client_id.");
        Json.Require(WalletHttp.IsHttps(query["request_uri"], out _), "The link's request_uri must be HTTPS.");
        var text = await http.GetTextAsync(query["request_uri"]!, "application/" + Type, ct).ConfigureAwait(false);
        try
        {
            return Read(text, clientId, clock.GetUtcNow()); // Read after the fetch, which may have been slow.
        }
        catch (Exception e) when (e is MalformedJoseException or FormatException)
        {
            throw Json.Refuse($"{Where} is not allowed. {e.Message}");
        }
    }

    public static System.Collections.Specialized.NameValueCollection ReadLink(string link, string scheme)
    {
        ArgumentNullException.ThrowIfNull(link);
        Json.Require(Uri.TryCreate(link, UriKind.Absolute, out var uri) && uri.Scheme == scheme, $"The link must start with {scheme}://.");
        var query = HttpUtility.ParseQueryString(uri!.Query);
        Json.Require(query.AllKeys.All(key => key is not null && query.GetValues(key)!.Length == 1), "The link has a repeated or empty field.");
        return query;
    }

    private static SiteRequest Read(string text, string linkClientId, DateTimeOffset now)
    {
        var jwt = SignedJwt.Parse(text, Type, 256 * 1024);
        var chain = jwt.Header.Required("x5c", JsonValueKind.Array, Where).Texts("x5c");
        Json.Require(chain.Length == 1, "x5c must hold one certificate.");
        var certificate = Certificates.Read(Convert.FromBase64String(chain[0]));
        Json.Require(jwt.Verify(certificate.PublicKey), $"{Where} has a wrong signature.");
        Json.Require(certificate.NotBefore <= now && now <= certificate.NotAfter, "The site's certificate is not valid now.");

        var claims = jwt.Claims;
        Json.Require(!claims.Has("transaction_data"), "transaction_data is not supported, and must not be ignored.");
        var clientId = claims.RequiredText("client_id", Where);
        Json.Require(certificate.Host is not null && clientId == ClientIdPrefix + certificate.Host && clientId == linkClientId,
            "client_id must be x509_san_dns: and the certificate's host, both in the link and in the request.");
        var responseUri = claims.RequiredText("response_uri", Where);
        Json.Require(WalletHttp.IsHttps(responseUri, out var uri) && uri.Host == certificate.Host, "response_uri must be HTTPS, on the certificate's host.");
        Json.Require(StrictJson.Text(claims, "aud") == Audience, $"aud must be {Audience}.");
        Json.Require(StrictJson.Text(claims, "response_type") == "vp_token", "response_type must be vp_token.");
        if (JsonFields.Time(claims, "exp") is not { } expiresAt || now >= expiresAt) throw Json.Refuse($"{Where} has expired, or has no exp.");
        Json.Require(JsonFields.Time(claims, "iat") is not { } issuedAt || issuedAt <= now + ClockAllowance, $"{Where} is from the future.");

        var metadata = claims.Required("client_metadata", JsonValueKind.Object, Where);
        var formats = metadata.Required("vp_formats_supported", JsonValueKind.Object, Where).Required("mso_mdoc", JsonValueKind.Object, Where);
        foreach (var name in new[] { "issuerauth_alg_values", "deviceauth_alg_values" })
            Json.Require(!formats.Has(name) || formats.GetProperty(name).Contains(CoseAlgorithm), $"{name} must include ML-DSA-65 (-49).");

        return new(clientId, certificate.Host!, responseUri, claims.RequiredText("nonce", Where), claims.RequiredText("state", Where),
            ReadGroups(claims.Required("dcql_query", JsonValueKind.Object, Where)), ReadEncryptionKey(StrictJson.Text(claims, "response_mode"), metadata), expiresAt);
    }

    private static JsonElement? ReadEncryptionKey(string? mode, JsonElement metadata)
    {
        if (mode == "direct_post") return null;
        Json.Require(mode == "direct_post.jwt", "response_mode must be direct_post or direct_post.jwt.");
        Json.Require(metadata.Required("encrypted_response_enc_values_supported", JsonValueKind.Array, Where).Contains("A256GCM"), "Encrypted answers must use A256GCM.");
        foreach (var key in metadata.Required("jwks", JsonValueKind.Object, Where).Required("keys", JsonValueKind.Array, Where).EnumerateArray())
        {
            if (key.ValueKind != JsonValueKind.Object || StrictJson.Text(key, "alg") != "ECDH-ES" || StrictJson.Text(key, "crv") != "P-256") continue;
            if (string.IsNullOrEmpty(StrictJson.Text(key, "kid")) || (key.Has("use") && StrictJson.Text(key, "use") != "enc")) continue;
            AnswerEncryption.Thumbprint(key); // Refuses a point that is not on the curve.
            return key;
        }
        throw Json.Refuse("jwks has no P-256 key with alg ECDH-ES and a kid.");
    }

    private static List<AskedFact[]> ReadGroups(JsonElement query)
    {
        var facts = query.Required("credentials", JsonValueKind.Array, Where).EnumerateArray().Select(ReadFact).ToArray();
        Json.Require(facts.Length is >= 1 and <= MaxFacts, $"{Where} must ask for 1 to {MaxFacts} facts.");
        Json.Require(facts.DistinctBy(f => f.Id).Count() == facts.Length, "Two entries have the same id.");
        if (!query.Has("credential_sets")) return [RequireDistinct(facts)];

        var sets = query.Required("credential_sets", JsonValueKind.Array, Where);
        Json.Require(sets.GetArrayLength() == 1, "Only one credential set is supported.");
        var options = sets[0].Required("options", JsonValueKind.Array, Where);
        Json.Require(options.GetArrayLength() > 0 && options.EnumerateArray().All(o => o.ValueKind == JsonValueKind.Array && o.GetArrayLength() > 0), "A credential set has an empty option.");
        return [.. options.EnumerateArray().Select(option => RequireDistinct(option.Texts("An option").Select(id =>
            facts.FirstOrDefault(f => f.Id == id) ?? throw Json.Refuse("An option names an entry that is not there.")).ToArray()))];
    }

    /// <summary>Otherwise one request could use up many credentials.</summary>
    private static AskedFact[] RequireDistinct(AskedFact[] group)
    {
        Json.Require(group.DistinctBy(f => f.Id).Count() == group.Length, "An option names the same entry twice.");
        Json.Require(group.DistinctBy(f => f.Claim).Count() == group.Length, "It asks for the same fact twice.");
        return group;
    }

    private static AskedFact ReadFact(JsonElement entry)
    {
        var id = entry.RequiredText("id", "An entry");
        Json.Require(StrictJson.Text(entry, "format") == "mso_mdoc", "Every entry's format must be mso_mdoc.");
        var type = entry.Required("meta", JsonValueKind.Object, "An entry").RequiredText("doctype_value", "An entry");
        var claims = entry.Required("claims", JsonValueKind.Array, "An entry");
        Json.Require(claims.GetArrayLength() == 1, "Every entry must ask for exactly one claim.");
        Json.Require(!claims[0].Has("values"), "Asking for certain values is not supported.");
        var path = claims[0].Required("path", JsonValueKind.Array, "An entry").Texts("A claim's path");
        Json.Require(path.Length == 2, "A claim's path must have a namespace and a name.");
        return new AskedFact(id, new MdocClaim(type, path[0], path[1]));
    }
}
