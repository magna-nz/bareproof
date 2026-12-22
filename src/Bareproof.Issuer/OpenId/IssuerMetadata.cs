using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Rules;

namespace Bareproof.Issuer.OpenId;

/// <summary>The issuer's addresses and its two public documents.</summary>
internal sealed class IssuerMetadata
{
    public const string CodeGrant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
    public const string RefreshGrant = "refresh_token";
    private const string Algorithm = "ML-DSA-65";
    private const int CoseAlgorithm = -49;

    public IssuerMetadata(OpenIdIssuerOptions options)
    {
        TokenEndpoint = options.IssuerId + "/token";
        CredentialEndpoint = options.IssuerId + "/credential";
        Issuer = new ProtocolReply(200, HttpText.Json, DescribeIssuer(options).ToJsonString());
        Server = new ProtocolReply(200, HttpText.Json, DescribeServer(options).ToJsonString());
    }

    public string TokenEndpoint { get; }
    public string CredentialEndpoint { get; }
    public ProtocolReply Issuer { get; }
    public ProtocolReply Server { get; }

    private JsonObject DescribeIssuer(OpenIdIssuerOptions options)
    {
        var configurations = new JsonObject();
        foreach (var fact in options.Facts) configurations[fact.Id] = Describe(fact);
        return new JsonObject
        {
            ["credential_issuer"] = options.IssuerId,
            ["credential_endpoint"] = CredentialEndpoint,
            ["nonce_endpoint"] = options.IssuerId + "/nonce",
            ["batch_credential_issuance"] = new JsonObject { ["batch_size"] = options.MaxBatchSize },
            ["credential_configurations_supported"] = configurations,
        };
    }

    // Both algorithm lists matter: without them Multipaz silently uses P-256.
    private static JsonObject Describe(Fact fact) => new()
    {
        ["format"] = "mso_mdoc",
        ["doctype"] = fact.Claim.DocType,
        ["cryptographic_binding_methods_supported"] = new JsonArray("cose_key"),
        ["credential_signing_alg_values_supported"] = new JsonArray(CoseAlgorithm),
        ["proof_types_supported"] = new JsonObject
        {
            ["jwt"] = new JsonObject { ["proof_signing_alg_values_supported"] = new JsonArray(Algorithm) },
        },
        ["bareproof_rule"] = fact.Rule.CanonicalJson(),
        ["credential_metadata"] = new JsonObject
        {
            ["display"] = new JsonArray(new JsonObject { ["name"] = fact.Name }),
            ["claims"] = new JsonArray(new JsonObject { ["path"] = new JsonArray(fact.Claim.Namespace, fact.Claim.Element) }),
        },
    };

    private JsonObject DescribeServer(OpenIdIssuerOptions options)
    {
        var grants = new JsonArray(CodeGrant);
        if (options.AllowRefills) grants.Add((JsonNode)RefreshGrant);
        return new JsonObject
        {
            ["issuer"] = options.IssuerId,
            ["token_endpoint"] = TokenEndpoint,
            ["grant_types_supported"] = grants,
            ["token_endpoint_auth_methods_supported"] = new JsonArray("none"), // Without it, Multipaz demands wallet attestation.
            ["dpop_signing_alg_values_supported"] = new JsonArray(Algorithm),
            ["pre-authorized_grant_anonymous_access_supported"] = true,
        };
    }
}
