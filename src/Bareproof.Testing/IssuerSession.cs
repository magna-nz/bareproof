using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;

namespace Bareproof.Testing;

/// <summary>A credential and its key. Used once, then forgotten.</summary>
internal sealed record WalletCredential(byte[] IssuerSigned, ISigningKey Key, MdocClaim Claim, string IssuerId, ValidityPeriod Validity);

/// <summary>What is needed for more batches.</summary>
internal sealed record RefillGrant(string IssuerId, string ConfigurationId, string RefreshToken, ISigningKey DpopKey);

/// <summary>Collects one batch from one issuer.</summary>
internal sealed class IssuerSession(WalletHttp http, Core.TrustedIssuer trusted, string configurationId, ISigningKey dpopKey, TimeProvider clock)
{
    public const string CodeGrant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
    private const string Algorithm = "ML-DSA-65";
    private const int CoseAlgorithm = -49;
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);
    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private string IssuerId => trusted.Issuer.IssuerId;

    public async Task<(IReadOnlyList<WalletCredential> Credentials, RefillGrant? Refill)> CollectAsync(Dictionary<string, string> grant, int count, CancellationToken ct)
    {
        var (credentialEndpoint, nonceEndpoint, batchSize, claim) = await ReadIssuerMetadataAsync(ct).ConfigureAwait(false);
        var tokenEndpoint = await ReadServerMetadataAsync(ct).ConfigureAwait(false);

        var dpop = await SignDpopAsync(tokenEndpoint, null, ct).ConfigureAwait(false);
        var token = await http.PostAsync(tokenEndpoint, new FormUrlEncodedContent(grant), new Dictionary<string, string> { ["DPoP"] = dpop }, ct).ConfigureAwait(false);
        var accessToken = token.RequiredText("access_token", "The token reply");
        Json.Require(StrictJson.Text(token, "token_type")?.Equals("DPoP", StringComparison.OrdinalIgnoreCase) == true, "The token is not tied to our key: token_type must be DPoP.");
        var refreshToken = StrictJson.Text(token, "refresh_token");

        // A new key for every credential, so that two of them can never be linked.
        var keys = Enumerable.Range(0, Math.Min(count, batchSize)).Select(_ => new SoftwareSigningKey(MlDsa.GenerateSeed())).ToArray();
        var nonce = (await http.PostAsync(nonceEndpoint, null, NoHeaders, ct).ConfigureAwait(false)).RequiredText("c_nonce", "The nonce reply");
        var proofs = await Task.WhenAll(keys.Select(key => SignProofAsync(key, nonce, ct))).ConfigureAwait(false);
        var body = new JsonObject
        {
            ["credential_configuration_id"] = configurationId,
            ["proofs"] = new JsonObject { ["jwt"] = new JsonArray([.. proofs.Select(p => (JsonNode)p)]) },
        };
        var content = new StringContent(body.ToJsonString(), new MediaTypeHeaderValue(HttpText.Json));
        var headers = new Dictionary<string, string>
        {
            ["Authorization"] = $"DPoP {accessToken}",
            ["DPoP"] = await SignDpopAsync(credentialEndpoint, accessToken, ct).ConfigureAwait(false),
        };
        var reply = await http.PostAsync(credentialEndpoint, content, headers, ct, WalletHttp.MaxCredentialReplyBytes).ConfigureAwait(false);

        var credentials = Check(reply, keys, claim);
        return (credentials, refreshToken is null ? null : new RefillGrant(IssuerId, configurationId, refreshToken, dpopKey));
    }

    private async Task<(string Credential, string Nonce, int BatchSize, MdocClaim Claim)> ReadIssuerMetadataAsync(CancellationToken ct)
    {
        const string where = "The issuer metadata";
        var json = await http.GetJsonAsync(IssuerId + "/.well-known/openid-credential-issuer", ct).ConfigureAwait(false);
        Json.Require(StrictJson.Text(json, "credential_issuer") == IssuerId, $"{where} is for another issuer.");

        var configuration = json.Required("credential_configurations_supported", JsonValueKind.Object, where).Required(configurationId, JsonValueKind.Object, where);
        Json.Require(StrictJson.Text(configuration, "format") == "mso_mdoc", "The credential's format must be mso_mdoc.");
        Json.Require(configuration.Required("credential_signing_alg_values_supported", JsonValueKind.Array, where).Contains(CoseAlgorithm), "The issuer must sign with ML-DSA-65 (-49).");
        Json.Require(configuration.Required("proof_types_supported", JsonValueKind.Object, where).Required("jwt", JsonValueKind.Object, where)
            .Required("proof_signing_alg_values_supported", JsonValueKind.Array, where).Contains(Algorithm), "The issuer must accept ML-DSA-65 proofs.");

        var claims = configuration.Required("credential_metadata", JsonValueKind.Object, where).Required("claims", JsonValueKind.Array, where);
        Json.Require(claims.GetArrayLength() == 1, "A credential must have exactly one claim.");
        var path = claims[0].Required("path", JsonValueKind.Array, where).Texts("A claim's path");
        Json.Require(path.Length == 2, "A claim's path must have a namespace and a name.");
        var claim = new MdocClaim(configuration.RequiredText("doctype", where), path[0], path[1]);
        Json.Require(trusted.AllowedClaims.Contains(claim), "The trust list does not allow this issuer to state this fact.");

        var batchSize = 1;
        if (json.Has("batch_credential_issuance"))
        {
            var size = json.Required("batch_credential_issuance", JsonValueKind.Object, where).Required("batch_size", JsonValueKind.Number, where);
            Json.Require(size.TryGetInt32(out batchSize) && batchSize >= 1, "batch_size must be a whole number from 1.");
        }
        return (Endpoint(json, "credential_endpoint", where), Endpoint(json, "nonce_endpoint", where), batchSize, claim);
    }

    private async Task<string> ReadServerMetadataAsync(CancellationToken ct)
    {
        const string where = "The server metadata";
        var json = await http.GetJsonAsync(IssuerId + "/.well-known/oauth-authorization-server", ct).ConfigureAwait(false);
        Json.Require(StrictJson.Text(json, "issuer") == IssuerId, $"{where} is for another issuer.");
        Json.Require(json.Required("dpop_signing_alg_values_supported", JsonValueKind.Array, where).Contains(Algorithm), "The issuer must accept ML-DSA-65 DPoP proofs.");
        Json.Require(json.Required("token_endpoint_auth_methods_supported", JsonValueKind.Array, where).Contains("none"), "The issuer must accept wallets with no client authentication.");
        return Endpoint(json, "token_endpoint", where);
    }

    /// <summary>Under the issuer's own address, so that the metadata cannot send our tokens elsewhere.</summary>
    private string Endpoint(JsonElement json, string name, string where)
    {
        var url = json.RequiredText(name, where);
        Json.Require(WalletHttp.IsHttps(url, out var uri) && url.StartsWith(IssuerId + "/", StringComparison.Ordinal) && uri.AbsoluteUri == url, $"{name} must be under {IssuerId}.");
        return url;
    }

    private Task<string> SignDpopAsync(string url, string? accessToken, CancellationToken ct)
    {
        var claims = new JsonObject
        {
            ["htm"] = "POST", ["htu"] = url, ["iat"] = clock.GetUtcNow().ToUnixTimeSeconds(), ["jti"] = Base64Url.Encode(RandomNumberGenerator.GetBytes(16)),
        };
        if (accessToken is not null) claims["ath"] = Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(accessToken)));
        return SignedJwt.CreateAsync(dpopKey, "dpop+jwt", new JsonObject { ["jwk"] = Jwk.FromPublicKey(dpopKey.PublicKey) }, claims, ct);
    }

    private Task<string> SignProofAsync(ISigningKey key, string nonce, CancellationToken ct) => SignedJwt.CreateAsync(key, "openid4vci-proof+jwt",
        new JsonObject { ["jwk"] = Jwk.FromPublicKey(key.PublicKey) },
        new JsonObject { ["aud"] = IssuerId, ["iat"] = clock.GetUtcNow().ToUnixTimeSeconds(), ["nonce"] = nonce }, ct);

    /// <summary>One bad credential refuses them all.</summary>
    private List<WalletCredential> Check(JsonElement reply, IReadOnlyList<ISigningKey> keys, MdocClaim claim)
    {
        var list = reply.Required("credentials", JsonValueKind.Array, "The credential reply");
        Json.Require(list.GetArrayLength() == keys.Count, "The issuer must return one credential for each proof.");
        var now = clock.GetUtcNow();
        var certificates = new[] { now, now - ClockAllowance, now + ClockAllowance }.Select(trusted.Issuer.CurrentCertificate).ToArray();

        var checkedOnes = new List<WalletCredential>();
        var randoms = new HashSet<string>();
        foreach (var (entry, key) in list.EnumerateArray().Zip(keys))
        {
            byte[] bytes;
            IssuerSigned credential;
            MdocClaim stated;
            try
            {
                bytes = Base64Url.Decode(entry.RequiredText("credential", "The credential reply"));
                credential = IssuerSigned.Parse(bytes);
                stated = credential.RequireProfile();
            }
            catch (Exception e) when (e is MalformedJoseException or MalformedMdocException or ProfileViolationException)
            {
                throw Json.Refuse($"A credential is not allowed. {e.Message}");
            }

            Json.Require(stated == claim, "A credential states another fact.");
            Json.Require(credential.DevicePublicKey.AsSpan().SequenceEqual(key.PublicKey), "A credential is for another key. They must be in the order of the proofs.");
            Json.Require(certificates.Any(c => c is not null && c.AsSpan().SequenceEqual(credential.CertificateDer)), "A credential is not signed under the issuer's current certificate.");
            Json.Require(credential.VerifyIssuer(), "A credential's signature is wrong.");
            Json.Require(credential.Validity.IsExpectedAt(now, trusted.Issuer.LifetimeWeeks), "A credential has unexpected dates, which could be used to recognise the user.");
            Json.Require(credential.Items.All(item => randoms.Add(Convert.ToHexString(item.Random))), "Two credentials have the same random value, so sites could link them.");
            checkedOnes.Add(new WalletCredential(bytes, key, claim, IssuerId, credential.Validity));
        }
        return checkedOnes;
    }
}
