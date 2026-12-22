using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Tests.Support;
using Bareproof.Testing.Tests.Support;
using Bareproof.Verifier.OpenId;

namespace Bareproof.Testing.Tests;

public class HostileSiteTests
{
    /// <summary>The user must not even be asked, nothing may be sent, and nothing used up.</summary>
    private static async Task AssertRefusedAsync(Net net, string message, string? link = null)
    {
        await net.CollectAsync(1);
        var e = await Assert.ThrowsAsync<WalletRefusedException>(async () =>
            await net.Wallet.PresentAsync(link ?? await net.AskAsync(), _ => throw new InvalidOperationException("The user was asked.")));
        Assert.Contains(message, e.Message);
        Assert.Equal(1, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        Assert.Empty(net.SentTo("/response/"));
    }

    public static TheoryData<string, Action<JsonObject>, string> Claims()
    {
        static JsonObject Entry(JsonObject j) => j["dcql_query"]!["credentials"]![0]!.AsObject();
        static JsonObject Meta(JsonObject j) => j["client_metadata"]!.AsObject();
        static JsonObject Key(JsonObject j) => Meta(j)["jwks"]!["keys"]![0]!.AsObject();
        var now = TestKeys.Now.ToUnixTimeSeconds();
        return new()
        {
            { "client_id", j => j["client_id"] = "x509_san_dns:other.example", "client_id" },
            { "client_id prefix", j => j["client_id"] = "shop.example", "client_id" },
            { "response host", j => j["response_uri"] = "https://evil.example/response/x", "response_uri" },
            { "response lookalike", j => j["response_uri"] = "https://shop.example.evil.example/x", "response_uri" },
            { "response user", j => j["response_uri"] = "https://shop.example@evil.example/x", "response_uri" },
            { "response http", j => j["response_uri"] = "http://shop.example/response/x", "response_uri" },
            { "no response", j => j.Remove("response_uri"), "response_uri" },
            { "aud", j => j["aud"] = "https://shop.example", "aud" },
            { "no aud", j => j.Remove("aud"), "aud" },
            { "type", j => j["response_type"] = "code", "response_type" },
            { "expired", j => j["exp"] = now, "expired" },
            { "no exp", j => j.Remove("exp"), "expired" },
            { "future", j => j["iat"] = now + 301, "future" },
            { "no nonce", j => j.Remove("nonce"), "nonce" },
            { "no state", j => j.Remove("state"), "state" },
            { "mode", j => j["response_mode"] = "fragment", "response_mode" },
            { "p256 issuer", j => Meta(j)["vp_formats_supported"]!["mso_mdoc"]!["issuerauth_alg_values"] = new JsonArray(-7), "issuerauth_alg_values" },
            { "p256 device", j => Meta(j)["vp_formats_supported"]!["mso_mdoc"]!["deviceauth_alg_values"] = new JsonArray(-7), "deviceauth_alg_values" },
            { "no formats", j => Meta(j).Remove("vp_formats_supported"), "vp_formats_supported" },
            { "enc", j => Meta(j)["encrypted_response_enc_values_supported"] = new JsonArray("A128GCM"), "A256GCM" },
            { "no keys", j => Meta(j)["jwks"]!["keys"] = new JsonArray(), "jwks" },
            { "key alg", j => Key(j).Remove("alg"), "jwks" },
            { "key kid", j => Key(j).Remove("kid"), "jwks" },
            { "key use", j => Key(j)["use"] = "sig", "jwks" },
            { "key off curve", j => Key(j)["y"] = Base64Url.Encode(new byte[32]), "curve" },
            { "no query", j => j.Remove("dcql_query"), "dcql_query" },
            { "no entries", j => j["dcql_query"]!["credentials"] = new JsonArray(), "1 to 8" },
            { "nine entries", j => j["dcql_query"]!["credentials"] = new JsonArray([.. Enumerable.Range(0, 9).Select(i => { var e = Entry(j).DeepClone(); e["id"] = $"f{i}"; return e; })]), "1 to 8" },
            { "same id", j => j["dcql_query"]!["credentials"]!.AsArray().Add(Entry(j).DeepClone()), "same id" },
            { "format", j => Entry(j)["format"] = "dc+sd-jwt", "mso_mdoc" },
            { "two claims", j => Entry(j)["claims"]!.AsArray().Add(Entry(j)["claims"]![0]!.DeepClone()), "exactly one claim" },
            { "no claims", j => Entry(j).Remove("claims"), "claims" },
            { "values", j => Entry(j)["claims"]![0]!["values"] = new JsonArray(true), "values" },
            { "path", j => Entry(j)["claims"]![0]!["path"] = new JsonArray("age_over_18"), "path" },
            { "two sets", j => j["dcql_query"]!["credential_sets"] = JsonNode.Parse("""[{"options":[["proof"]]},{"options":[["proof"]]}]"""), "one credential set" },
            { "empty option", j => j["dcql_query"]!["credential_sets"] = JsonNode.Parse("""[{"options":[[]]}]"""), "empty option" },
            { "unknown option", j => j["dcql_query"]!["credential_sets"] = JsonNode.Parse("""[{"options":[["x"]]}]"""), "not there" },
            { "repeated in an option", j => j["dcql_query"]!["credential_sets"] = JsonNode.Parse("""[{"options":[["proof","proof"]]}]"""), "same entry twice" },
            { "same fact twice", j => { var e = Entry(j).DeepClone(); e["id"] = "again"; j["dcql_query"]!["credentials"]!.AsArray().Add(e); }, "same fact twice" },
            { "transaction data", j => j["transaction_data"] = new JsonArray("e30"), "transaction_data" },
            { "another fact", j => Entry(j)["claims"]![0]!["path"]![1] = "age_over_21", "not enough unused" },
        };
    }

    [Theory, MemberData(nameof(Claims), DisableDiscoveryEnumeration = true)]
    public async Task Each_wrong_claim_is_named_before_the_user_is_asked(string name, Action<JsonObject> change, string message)
    {
        Assert.NotEmpty(name);
        using var net = new Net();
        net.ChangeRequest(change);
        await AssertRefusedAsync(net, message);
    }

    [Fact]
    public async Task A_request_signed_again_without_changes_is_accepted()
    {
        using var net = new Net();
        await net.CollectAsync();
        net.ChangeRequest(j => j["client_metadata"]!["jwks"]!["keys"]![0]!.AsObject().Remove("use")); // Allowed to be missing.
        Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);
    }

    [Fact]
    public async Task The_signature_and_certificate_are_checked()
    {
        async Task<string> Certificate(string host, DateTimeOffset from, DateTimeOffset to) => Convert.ToBase64String(await Certificates.CreateSiteAsync(TestKeys.Site, host, from, to));
        var good = await Certificate("shop.example", TestKeys.NotBefore, TestKeys.NotAfter);
        foreach (var (x5c, key, type, message) in new (JsonNode?, SoftwareSigningKey?, string, string)[]
        {
            (new JsonArray(good), TestKeys.Issuer, "oauth-authz-req+jwt", "wrong signature"),
            (new JsonArray(good), null, "JWT", "wrong type"),
            (new JsonArray(good, good), null, "oauth-authz-req+jwt", "one certificate"),
            (new JsonArray(), null, "oauth-authz-req+jwt", "one certificate"),
            (null, null, "oauth-authz-req+jwt", "x5c"),
            (new JsonArray("!"), null, "oauth-authz-req+jwt", "not allowed"),
            (new JsonArray("AAAA"), null, "oauth-authz-req+jwt", "not allowed"),
            (new JsonArray(await Certificate("other.example", TestKeys.NotBefore, TestKeys.NotAfter)), null, "oauth-authz-req+jwt", "client_id"),
            (new JsonArray(Convert.ToBase64String(await Certificates.CreateIssuerAsync(TestKeys.Site, "shop.example", TestKeys.NotBefore, TestKeys.NotAfter))), null, "oauth-authz-req+jwt", "client_id"),
            (new JsonArray(await Certificate("shop.example", TestKeys.NotBefore, TestKeys.Now.AddSeconds(-1))), null, "oauth-authz-req+jwt", "not valid now"),
            (new JsonArray(await Certificate("shop.example", TestKeys.Now.AddSeconds(1), TestKeys.NotAfter)), null, "oauth-authz-req+jwt", "not valid now"),
        })
        {
            using var net = new Net();
            net.ChangeRequest(_ => { }, h => { h.Remove("x5c"); if (x5c is not null) h["x5c"] = x5c; }, key, type);
            await AssertRefusedAsync(net, message);
        }
    }

    [Theory]
    [InlineData("https://shop.example", "must start with")]
    [InlineData("openid4vp://?request_uri=https%3A%2F%2Fshop.example%2Frequest%2Fx", "no client_id")]
    [InlineData("openid4vp://?client_id=x509_san_dns%3Ashop.example", "request_uri must be HTTPS")]
    [InlineData("openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=http%3A%2F%2Fshop.example%2Frequest%2Fx", "request_uri must be HTTPS")]
    [InlineData("openid4vp://?client_id=a&client_id=b&request_uri=https%3A%2F%2Fshop.example%2Frequest%2Fx", "repeated")]
    [InlineData("openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=https%3A%2F%2Fshop.example%2Frequest%2Fx", "replied 404")]
    public async Task Bad_links_are_named(string link, string message)
    {
        using var net = new Net();
        await AssertRefusedAsync(net, message, link);
    }

    [Fact]
    public async Task The_link_and_the_request_must_name_the_same_site()
    {
        using var net = new Net();
        await AssertRefusedAsync(net, "client_id", (await net.AskAsync()).Replace("shop.example&", "bank.example&"));
    }

    [Theory]
    [InlineData(HttpStatusCode.Redirect, "application/oauth-authz-req+jwt", "replied 302")]
    [InlineData(HttpStatusCode.OK, "text/plain", "content type")]
    public async Task The_request_must_come_straight_from_its_address(HttpStatusCode status, string type, string message)
    {
        using var net = new Net();
        net.Change = (path, reply) =>
        {
            if (!path.StartsWith("/request/")) return reply;
            reply.StatusCode = status;
            reply.Content = Net.Content(reply.Content.ReadAsStringAsync().Result, type);
            return reply;
        };
        await AssertRefusedAsync(net, message);
    }

    /// <summary>The site may have seen the credential, so it must never be used again.</summary>
    [Fact]
    public async Task A_credential_is_gone_before_the_answer_is_sent_even_if_sending_fails()
    {
        using var net = new Net();
        await net.CollectAsync(2);
        int? left = null;
        net.Change = (path, reply) =>
        {
            if (!path.StartsWith("/response/")) return reply;
            left = net.Wallet.CredentialsLeft(MdocClaim.AgeOver18);
            throw new HttpRequestException("The line dropped.");
        };
        await Assert.ThrowsAsync<HttpRequestException>(async () => await net.Wallet.PresentAsync(await net.AskAsync(), _ => true));
        Assert.Equal((1, 1), (left, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18)));
        net.ChangeJson("/none", _ => { });
        Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);
    }

    [Theory]
    [InlineData("https://shop.example/back#response_code=1", true)]
    [InlineData("http://shop.example/back", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("/back", false)]
    [InlineData(null, false)]
    public async Task Only_an_https_page_is_opened_next(string? next, bool isReturned)
    {
        using var net = new Net();
        await net.CollectAsync(1);
        net.ChangeJson("/response/", j => { j.Remove("redirect_uri"); if (next is not null) j["redirect_uri"] = next; });
        Assert.Equal(isReturned ? next : null, await net.Wallet.PresentAsync(await net.AskAsync(), _ => true));
    }

    [Fact]
    public async Task An_encrypted_answer_shows_nothing_to_someone_on_the_way()
    {
        using var net = new Net();
        await net.CollectAsync(1);
        await net.Wallet.PresentAsync(await net.AskAsync(), _ => true);
        var body = Assert.Single(net.SentTo("/response/")).Body;
        Assert.StartsWith("response=", body);
        Assert.DoesNotContain("vp_token", body);
        Assert.DoesNotContain("state", body);
        var header = JsonElement.Parse(Base64Url.Decode(body["response=".Length..].Split('.')[0]));
        Assert.Equal(("ECDH-ES", "A256GCM"), (header.GetProperty("alg").GetString(), header.GetProperty("enc").GetString()));
    }

    [Fact]
    public async Task A_credential_used_by_another_request_during_consent_is_not_used_twice()
    {
        using var net = new Net();
        await net.CollectAsync(1);
        var (first, second) = (await net.AskAsync(session: "a"), await net.AskAsync(session: "b"));
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.PresentAsync(first, _ =>
        {
            Task.Run(() => net.Wallet.PresentAsync(second, _ => true)).Wait();
            return true;
        }));
        Assert.Contains("Another request", e.Message);
        Assert.Single(net.SentTo("/response/"));
        Assert.Equal(ProofFailure.NotAnswered, (await net.CompleteAsync(null, session: "a")).Failure);
    }
}
