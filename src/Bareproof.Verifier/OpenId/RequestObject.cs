using System.Text.Json.Nodes;
using Bareproof.Core;

namespace Bareproof.Verifier.OpenId;

/// <summary>The claims of the signed request in section 7.</summary>
internal static class RequestObject
{
    public const string ContentType = "application/oauth-authz-req+jwt";
    public const string Type = "oauth-authz-req+jwt";
    private const int CoseAlgorithm = -49;

    /// <param name="encryptionKey">Null if answers are not encrypted.</param>
    public static JsonObject Create(SavedRequest request, string state, JsonObject? encryptionKey, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        var metadata = new JsonObject();
        if (encryptionKey is not null)
        {
            metadata["jwks"] = new JsonObject { ["keys"] = new JsonArray(encryptionKey.DeepClone()) };
            metadata["encrypted_response_enc_values_supported"] = new JsonArray("A256GCM");
        }
        metadata["vp_formats_supported"] = new JsonObject
        {
            ["mso_mdoc"] = new JsonObject { ["issuerauth_alg_values"] = new JsonArray(CoseAlgorithm), ["deviceauth_alg_values"] = new JsonArray(CoseAlgorithm) },
        };

        return new JsonObject
        {
            ["client_id"] = request.ClientId,
            ["response_type"] = "vp_token",
            ["response_mode"] = encryptionKey is null ? "direct_post" : "direct_post.jwt",
            ["response_uri"] = request.ResponseUri,
            ["aud"] = "https://self-issued.me/v2",
            ["nonce"] = request.Nonce,
            ["state"] = state,
            ["iat"] = issuedAt.ToUnixTimeSeconds(),
            ["exp"] = expiresAt.ToUnixTimeSeconds(),
            ["dcql_query"] = CreateQuery(request.Policy),
            ["client_metadata"] = metadata,
        };
    }

    private static JsonObject CreateQuery(ProofPolicy policy)
    {
        var ids = SavedRequest.EntryIds(policy);
        var credentials = policy.Groups.Zip(ids).SelectMany(group => group.First.Zip(group.Second, CreateEntry));
        var query = new JsonObject { ["credentials"] = new JsonArray([.. credentials]) };
        if (ids.Length > 1)
        {
            var options = new JsonArray([.. ids.Select(group => new JsonArray([.. group.Select(id => (JsonNode)id)]))]);
            query["credential_sets"] = new JsonArray(new JsonObject { ["options"] = options });
        }
        return query;
    }

    private static JsonObject CreateEntry(MdocClaim claim, string id) => new()
    {
        ["id"] = id,
        ["format"] = "mso_mdoc",
        ["meta"] = new JsonObject { ["doctype_value"] = claim.DocType },
        ["claims"] = new JsonArray(new JsonObject { ["path"] = new JsonArray(claim.Namespace, claim.Element), ["intent_to_retain"] = false }),
    };
}
