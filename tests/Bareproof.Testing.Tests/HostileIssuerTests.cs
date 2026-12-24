using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using Bareproof.Testing.Tests.Support;
using static Bareproof.Core.Tests.Support.Cbor;

namespace Bareproof.Testing.Tests;

/// <summary>One thing is wrong each time. The wallet must say what, and keep nothing.</summary>
public class HostileIssuerTests
{
    private const string Metadata = "/.well-known/openid-credential-issuer";
    private const string Server = "/.well-known/oauth-authorization-server";

    private static async Task AssertRefusedAsync(Net net, string message, Func<Task>? act = null)
    {
        var e = await Assert.ThrowsAsync<WalletRefusedException>(act ?? (() => net.CollectAsync()));
        Assert.Contains(message, e.Message);
        Assert.Equal(0, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        Assert.DoesNotContain("eyJ", e.Message); // No JWTs.
    }

    public static TheoryData<string, string, Action<JsonObject>, string> JsonChanges()
    {
        static JsonObject Fact(JsonObject json) => json["credential_configurations_supported"]!["age_over_18"]!.AsObject();
        return new()
        {
            { "issuer", Metadata, j => j["credential_issuer"] = "https://other.example", "for another issuer" },
            { "no config", Metadata, j => j["credential_configurations_supported"]!.AsObject().Remove("age_over_18"), "age_over_18" },
            { "format", Metadata, j => Fact(j)["format"] = "jwt_vc_json", "mso_mdoc" },
            { "p256 credential", Metadata, j => Fact(j)["credential_signing_alg_values_supported"] = new JsonArray(-7, -9), "-49" },
            { "p256 proof", Metadata, j => Fact(j)["proof_types_supported"]!["jwt"]!["proof_signing_alg_values_supported"] = new JsonArray("ES256"), "ML-DSA-65 proofs" },
            { "two claims", Metadata, j => Fact(j)["credential_metadata"]!["claims"]!.AsArray().Add((JsonNode)new JsonObject()), "exactly one claim" },
            { "long path", Metadata, j => Fact(j)["credential_metadata"]!["claims"]![0]!["path"]!.AsArray().Add((JsonNode)"x"), "path" },
            { "path type", Metadata, j => Fact(j)["credential_metadata"]!["claims"]![0]!["path"] = new JsonArray(1, 2), "only text" },
            { "another fact", Metadata, j => Fact(j)["credential_metadata"]!["claims"]![0]!["path"]![1] = "age_over_21", "does not allow" },
            { "endpoint elsewhere", Metadata, j => j["credential_endpoint"] = "https://evil.example/credential", "credential_endpoint must be under" },
            { "endpoint lookalike", Metadata, j => j["credential_endpoint"] = "https://id.example.evil.example/credential", "credential_endpoint must be under" },
            { "endpoint http", Metadata, j => j["nonce_endpoint"] = "http://id.example/nonce", "nonce_endpoint must be under" },
            { "no nonce endpoint", Metadata, j => j.Remove("nonce_endpoint"), "nonce_endpoint" },
            { "batch zero", Metadata, j => j["batch_credential_issuance"]!["batch_size"] = 0, "batch_size" },
            { "server issuer", Server, j => j["issuer"] = "https://other.example", "for another issuer" },
            { "server dpop", Server, j => j["dpop_signing_alg_values_supported"] = new JsonArray("ES256"), "DPoP" },
            { "server auth", Server, j => j["token_endpoint_auth_methods_supported"] = new JsonArray("attest_jwt_client_auth"), "no client authentication" },
            { "token elsewhere", Server, j => j["token_endpoint"] = "https://evil.example/token", "token_endpoint must be under" },
            { "bearer token", "/token", j => j["token_type"] = "Bearer", "token_type must be DPoP" },
            { "no token", "/token", j => j.Remove("access_token"), "access_token" },
            { "no nonce", "/nonce", j => j["c_nonce"] = "", "c_nonce" },
            { "no credentials", "/credential", j => j.Remove("credentials"), "credentials" },
            { "too few", "/credential", j => j["credentials"]!.AsArray().RemoveAt(0), "one credential for each proof" },
            { "wrong order", "/credential", j => { var list = j["credentials"]!.AsArray(); var first = list[0]; list.RemoveAt(0); list.Add(first); }, "order of the proofs" },
            { "not base64", "/credential", j => j["credentials"]![2]!["credential"] = "!", "base64url" },
            { "not cbor", "/credential", j => j["credentials"]![2]!["credential"] = "AAAA", "not allowed" },
            { "a changed bit", "/credential", j => j["credentials"]![2]!["credential"] = Base64Url.Encode(TestKeys.Flip(Base64Url.Decode((string)j["credentials"]![2]!["credential"]!), 2500)), "A credential" },
        };
    }

    [Theory, MemberData(nameof(JsonChanges), DisableDiscoveryEnumeration = true)]
    public async Task Each_wrong_reply_is_named(string name, string path, Action<JsonObject> change, string message)
    {
        Assert.NotEmpty(name);
        using var net = new Net();
        net.ChangeJson(path, change);
        await AssertRefusedAsync(net, message);
    }

    public static TheoryData<string, string> Credentials => new()
    {
        { "dates", "unexpected dates" }, { "other week", "unexpected dates" }, { "tracking field", "UnknownField" }, { "field order", "WrongEncoding" }, { "element", "another fact" }, { "issuer key", "signature is wrong" },
        { "certificate", "current certificate" }, { "false", "ValueNotTrue" }, { "none", "" },
    };

    /// <summary>Credentials for the right key, signed properly unless that is what is wrong.</summary>
    [Theory, MemberData(nameof(Credentials))]
    public async Task Each_wrong_credential_is_named(string change, string message)
    {
        using var net = new Net();
        var otherCertificate = await Certificates.CreateIssuerAsync(TestKeys.Issuer, "Another", TestKeys.NotBefore, TestKeys.NotAfter);
        net.ChangeJson("/credential", json =>
        {
            var honest = IssuerSigned.Parse(Base64Url.Decode((string)json["credentials"]![0]!["credential"]!));
            var builder = new CredentialBuilder();
            builder.DeviceKey.Set(-1, Bytes(honest.DevicePublicKey));
            switch (change)
            {
                case "dates": builder.Validity.Set("validUntil", Date("2027-01-18T00:00:00Z")); break; // A week longer than published.
                case "other week":
                    foreach (var (name, date) in new[] { ("signed", "2026-12-14"), ("validFrom", "2026-12-14"), ("validUntil", "2027-01-04") }) builder.Validity.Set(name, Date($"{date}T00:00:00Z"));
                    break;
                case "tracking field": builder.Mso.Set("status", Int(5)); break;
                case "field order": builder.Validity.Reverse(); break;
                case "element": builder.Item.Set("elementIdentifier", Text("age_over_21")); break;
                case "issuer key": builder.Seed = TestKeys.Seed(50); break;
                case "certificate": builder.UnprotectedHeaders.Set(33, Bytes(otherCertificate)); break;
                case "false": builder.Item.Set("elementValue", False); break;
            }
            json["credentials"]![0]!["credential"] = Base64Url.Encode(builder.Build());
        });
        if (message == "") Assert.Equal(3, await net.CollectAsync());
        else await AssertRefusedAsync(net, message);
    }

    /// <summary>An issuer could mark some users by swapping the two outer fields, which it does not sign. The site must see the same order for everyone.</summary>
    [Fact]
    public async Task A_site_cannot_see_how_the_issuer_ordered_the_outer_fields()
    {
        using var net = new Net(encrypt: false);
        net.ChangeJson("/credential", json =>
        {
            var entry = json["credentials"]![0]!;
            var received = Base64Url.Decode((string)entry["credential"]!);
            var builder = new CredentialBuilder { IsOuterReversed = true };
            builder.DeviceKey.Set(-1, Bytes(IssuerSigned.Parse(received).DevicePublicKey));
            var swapped = builder.Build();
            Assert.True(IsSwapped(swapped) && !IsSwapped(received));
            entry["credential"] = Base64Url.Encode(swapped);
        });
        Assert.Equal(3, await net.CollectAsync());
        for (var i = 0; i < 3; i++)
            Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);

        var sent = net.SentTo("/response/").Select(r => System.Web.HttpUtility.ParseQueryString(r.Body)["vp_token"]!)
            .Select(token => Base64Url.Decode((string)JsonNode.Parse(token)!["proof"]![0]!)).ToArray();
        Assert.Equal(3, sent.Length);
        Assert.All(sent, response => Assert.False(IsSwapped(response)));

        static bool IsSwapped(byte[] cbor) => cbor.AsSpan().IndexOf(Ascii("issuerAuth")) < cbor.AsSpan().IndexOf(Ascii("nameSpaces"));
    }

    /// <summary>With one random value in a whole batch, sites could link a user's visits by themselves.</summary>
    [Fact]
    public async Task Two_credentials_with_the_same_random_value_are_refused()
    {
        using var net = new Net();
        net.ChangeJson("/credential", json =>
        {
            foreach (var entry in json["credentials"]!.AsArray().Take(2))
            {
                var builder = new CredentialBuilder();
                builder.DeviceKey.Set(-1, Bytes(IssuerSigned.Parse(Base64Url.Decode((string)entry!["credential"]!)).DevicePublicKey));
                entry["credential"] = Base64Url.Encode(builder.Build());
            }
        });
        await AssertRefusedAsync(net, "same random value");
    }

    [Theory]
    [InlineData(-299)] // The issuer's clock is just into the next week.
    [InlineData(299)]
    public async Task Clocks_may_differ_a_little_at_the_start_of_a_week(int seconds)
    {
        using var net = new Net();
        var monday = new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero);
        net.Clock.Now = seconds < 0 ? monday : monday.AddSeconds(-1);
        net.Change = (path, reply) => { if (path == "/credential") net.Clock.Now = net.Clock.Now.AddSeconds(seconds); return reply; };
        await net.CollectAsync();
        net.Clock.Now = monday.AddMinutes(10);
        Assert.Equal(3, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    [Theory]
    [InlineData(-299, true)]
    [InlineData(299, true)]
    [InlineData(-301, false)]
    [InlineData(301, false)]
    public async Task A_new_signing_key_may_start_a_little_early_or_late(int seconds, bool isAllowed)
    {
        var monday = new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero);
        var next = new SoftwareSigningKey(TestKeys.Seed(60));
        var certificate = await Certificates.CreateIssuerAsync(next, "Next", monday, monday.AddYears(1));
        using var net = new Net(issuerKeys: [TestKeys.CertifiedIssuer, new CertifiedKey(next, certificate)]);
        net.Trust = new([new Core.TrustedIssuer(new IssuerDescription(Net.IssuerId, 2, [TestKeys.IssuerCertificate, certificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);

        // The issuer is on one side of Monday, and the wallet on the other by the time it checks.
        net.Clock.Now = seconds < 0 ? monday : monday.AddSeconds(-1);
        net.Change = (path, reply) => { if (path == "/credential") net.Clock.Now = net.Clock.Now.AddSeconds(seconds < 0 ? seconds : seconds + 1); return reply; };
        if (isAllowed) Assert.Equal(3, await net.CollectAsync());
        else await AssertRefusedAsync(net, "current certificate");
    }

    [Fact]
    public async Task An_issuer_off_the_trust_list_is_sent_nothing()
    {
        using var net = new Net();
        net.Trust = new TrustSnapshot([], []);
        await AssertRefusedAsync(net, "not on the trust list");
        Assert.Empty(net.Requests);
    }

    public static TheoryData<string, Action<HttpResponseMessage>, string> HttpChanges => new()
    {
        { "redirect", r => { r.StatusCode = HttpStatusCode.Redirect; r.Headers.Location = new("https://evil.example"); }, "replied 302" },
        { "followed redirect", r => r.RequestMessage = new(HttpMethod.Get, "https://evil.example"), "redirected" },
        { "server error", r => { r.StatusCode = HttpStatusCode.InternalServerError; r.Content = Net.Content("<html>secret"); }, "replied 500." },
        { "long error", r => { r.StatusCode = HttpStatusCode.BadRequest; r.Content = Net.Content("""{"error":"<script>"}"""); }, "replied 400." },
        { "content type", r => r.Content = Net.Content("{}", "text/html"), "content type application/json" },
        { "not json", r => r.Content = Net.Content("{"), "valid JSON" },
        { "repeated field", r => r.Content = Net.Content("""{"a":1,"a":1}"""), "valid JSON" },
        { "too large", r => r.Content = Net.Content($$"""{"a":"{{new string('a', 1024 * 1024)}}"}"""), "more than 1 MiB" },
    };

    [Theory, MemberData(nameof(HttpChanges), DisableDiscoveryEnumeration = true)]
    public async Task Bad_http_replies_are_refused_at_every_step(string name, Action<HttpResponseMessage> change, string message)
    {
        Assert.NotEmpty(name);
        foreach (var step in new[] { Metadata, Server, "/token", "/nonce", "/credential" })
        {
            using var net = new Net();
            net.Change = (path, reply) => { if (path == step) change(reply); return reply; };
            await AssertRefusedAsync(net, message);
        }
    }

    [Theory]
    [InlineData("https://id.example", "must start with")]
    [InlineData("not a link", "must start with")]
    [InlineData("openid-credential-offer://?x=1", "no credential_offer")]
    [InlineData("openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fid.example", "no credential_offer")]
    [InlineData("openid-credential-offer://?credential_offer={}&credential_offer={}", "repeated")]
    [InlineData("openid-credential-offer://?credential_offer={", "not allowed")]
    [InlineData("openid-credential-offer://?credential_offer={}", "credential_issuer")]
    public async Task Bad_offers_are_named(string link, string message)
    {
        using var net = new Net();
        await AssertRefusedAsync(net, message, () => net.Wallet.CollectAsync(link, null));
        Assert.Empty(net.Requests);
    }

    [Fact]
    public async Task The_transaction_code_must_match_the_offer()
    {
        using var net = new Net();
        await AssertRefusedAsync(net, "needs its transaction code", async () => await net.Wallet.CollectAsync((await net.OfferAsync()).Link, null));
        await AssertRefusedAsync(net, "has no transaction code", async () => await net.Wallet.CollectAsync((await net.OfferAsync(withCode: false)).Link, "12345678"));
        await AssertRefusedAsync(net, "invalid_grant", async () => await net.Wallet.CollectAsync((await net.OfferAsync()).Link, "x"));
        Assert.Equal(3, await net.Wallet.CollectAsync((await net.OfferAsync(withCode: false)).Link, null, 3));
    }

    [Fact]
    public async Task An_offer_for_two_credentials_is_refused()
    {
        using var net = new Net();
        var link = Uri.UnescapeDataString((await net.OfferAsync()).Link).Replace("[\"age_over_18\"]", "[\"age_over_18\",\"member_v1\"]");
        await AssertRefusedAsync(net, "one credential", () => net.Wallet.CollectAsync(link, "x"));
    }
}
