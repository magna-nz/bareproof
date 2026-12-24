using System.Text.Json;
using System.Web;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;
using Bareproof.Verifier.OpenId;
using Bareproof.Verifier.Tests.Support;

namespace Bareproof.Verifier.Tests;

public class PolicyTests
{
    private static readonly MdocClaim A = new("a.b", "a.b", "a"), B = new("a.b", "a.b", "b"), C = new("a.b", "a.b", "c");
    private static MdocClaim[] Claims(int count) => [.. Enumerable.Range(0, count).Select(i => new MdocClaim("a.b", "a.b", $"c{i}"))];

    [Fact]
    public void Equal_policies_ask_for_the_same_groups_in_any_order()
    {
        Assert.Equal(ProofPolicy.Require(A), ProofPolicy.AllOf(A));
        Assert.Equal(ProofPolicy.AllOf(A, B), ProofPolicy.AllOf(B, A));
        Assert.Equal(ProofPolicy.AnyOf(ProofPolicy.AllOf(A, B), ProofPolicy.Require(C)), ProofPolicy.AnyOf(ProofPolicy.Require(C), ProofPolicy.AllOf(B, A)));
        Assert.Equal(ProofPolicy.AllOf(A, B).GetHashCode(), ProofPolicy.AllOf(B, A).GetHashCode());
        Assert.True(ProofPolicy.Require(A).Equals((object)ProofPolicy.Require(A)));
    }

    [Fact]
    public void Different_policies_are_not_equal()
    {
        ProofPolicy[] all =
        [
            ProofPolicy.Require(A), ProofPolicy.Require(B), ProofPolicy.AllOf(A, B), ProofPolicy.AnyOf(ProofPolicy.Require(A), ProofPolicy.Require(B)),
            ProofPolicy.Require(A with { DocType = "x.y" }), ProofPolicy.Require(A with { Namespace = "x.y" }), ProofPolicy.Require(new("a", "b.a.b", "a")),
        ];
        foreach (var (x, i) in all.Select((p, i) => (p, i)))
            foreach (var (y, j) in all.Select((p, j) => (p, j))) Assert.Equal(i == j, x.Equals(y));
        Assert.False(all[0].Equals(null));
        Assert.False(all[0].Equals("text"));
    }

    [Fact]
    public void There_are_limits()
    {
        Assert.Equal(8, ProofPolicy.AllOf(Claims(8)).Groups[0].Count);
        Assert.Equal(4, ProofPolicy.AnyOf([.. Claims(4).Select(ProofPolicy.Require)]).Groups.Count);
        foreach (var bad in new Action[]
        {
            () => ProofPolicy.AllOf(), () => ProofPolicy.AllOf(Claims(9)), () => ProofPolicy.AllOf(A, A), () => ProofPolicy.Require(null!),
            () => ProofPolicy.Require(A with { Element = "" }), () => ProofPolicy.Require(A with { DocType = "" }), () => ProofPolicy.Require(A with { Namespace = null! }),
            () => ProofPolicy.AnyOf(), () => ProofPolicy.AnyOf([.. Claims(5).Select(ProofPolicy.Require)]), () => ProofPolicy.AnyOf(null!, null!),
            () => ProofPolicy.AnyOf(ProofPolicy.AllOf(A, B), ProofPolicy.AllOf(B, A)),
            () => ProofPolicy.AnyOf(ProofPolicy.AllOf(Claims(8)), ProofPolicy.Require(A)),
        }) Assert.ThrowsAny<ArgumentException>(bad);
    }

    [Fact]
    public void A_policy_cannot_be_changed_afterwards()
    {
        var claims = new[] { A, B };
        var policy = ProofPolicy.AllOf(claims);
        claims[0] = C;
        Assert.Equal([A, B], policy.Groups[0]);
        Assert.Throws<NotSupportedException>(() => ((IList<MdocClaim>)policy.Groups[0])[0] = C);
    }
}

public class RequestTests
{
    private readonly Site _site = new();

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_request_is_the_contracts_example(bool encrypt)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypt };
        var asked = await _site.AskAsync();
        var iat = TestKeys.Now.ToUnixTimeSeconds();
        var key = asked.Key;
        var encryption = encrypt ? $$"""
            "jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"{{key!.Value.GetProperty("x").GetString()}}","y":"{{key.Value.GetProperty("y").GetString()}}",
              "use":"enc","alg":"ECDH-ES","kid":"{{key.Value.GetProperty("kid").GetString()}}"}]},
            "encrypted_response_enc_values_supported":["A256GCM"],
            """ : "";
        // The random values never contain "<", so no placeholder can match a part of one.
        var expected = """
            {"client_id":"x509_san_dns:shop.example","response_type":"vp_token","response_mode":"direct_post<MODE>",
             "response_uri":"https://shop.example/bareproof/response/<ANSWER>","aud":"https://self-issued.me/v2",
             "nonce":"<NONCE>","state":"<STATE>","iat":<IAT>,"exp":<EXP>,
             "dcql_query":{"credentials":[{"id":"proof","format":"mso_mdoc",
               "meta":{"doctype_value":"eu.europa.ec.av.1"},
               "claims":[{"path":["eu.europa.ec.av.1","age_over_18"],"intent_to_retain":false}]}]},
             "client_metadata":{<ENCRYPTION>
               "vp_formats_supported":{"mso_mdoc":{"issuerauth_alg_values":[-49],"deviceauth_alg_values":[-49]}}}}
            """.Replace("<MODE>", encrypt ? ".jwt" : "").Replace("<ANSWER>", asked.AnswerId).Replace("<NONCE>", asked.Text("nonce")).Replace("<STATE>", asked.Text("state"))
            .Replace("<IAT>", $"{iat}").Replace("<EXP>", $"{iat + 120}").Replace("<ENCRYPTION>", encryption);
        Assert.True(JsonElement.DeepEquals(JsonElement.Parse(expected), asked.Jwt.Claims), asked.Jwt.Claims.GetRawText());
        Assert.Equal(["x5c", "typ", "alg"], asked.Jwt.Header.EnumerateObject().Select(p => p.Name));
        var certificate = Convert.FromBase64String(Assert.Single(asked.Jwt.Header.GetProperty("x5c").EnumerateArray()).GetString()!);
        Assert.Equal("shop.example", Certificates.Read(certificate).Host);
        Assert.True(asked.Jwt.Verify(Certificates.Read(certificate).PublicKey));
    }

    [Fact]
    public async Task The_link_has_only_the_client_and_the_request_address()
    {
        var asked = await _site.AskAsync();
        Assert.StartsWith("openid4vp://?client_id=x509_san_dns%3Ashop.example&request_uri=https%3A%2F%2Fshop.example%2Fbareproof%2Frequest%2F", asked.Link);
        Assert.Equal(2, HttpUtility.ParseQueryString(new Uri(asked.Link).Query).Count);
        foreach (var secret in new[] { asked.AnswerId, asked.Text("state"), asked.Text("nonce"), Site.Session }) Assert.DoesNotContain(secret, asked.Link);
    }

    [Fact]
    public async Task Every_random_value_is_separate_and_new()
    {
        var values = new List<string>();
        for (var i = 0; i < 20; i++)
        {
            var asked = await _site.AskAsync();
            values.AddRange([asked.RequestId, asked.AnswerId, asked.Text("state"), asked.Text("nonce"), asked.Key!.Value.GetProperty("kid").GetString()!, asked.Key.Value.GetProperty("x").GetString()!]);
        }
        Assert.Equal(120, values.Distinct().Count());
        Assert.All(values, v => Assert.Equal(43, v.Length));
    }

    [Fact]
    public async Task Several_facts_in_one_group_need_no_sets()
    {
        var query = (await _site.AskAsync(ProofPolicy.AllOf(MdocClaim.AgeOver18, Site.Member))).Jwt.Claims.GetProperty("dcql_query");
        Assert.Equal(["f0", "f1"], query.GetProperty("credentials").EnumerateArray().Select(c => c.GetProperty("id").GetString()));
        Assert.Equal("member_v1", query.GetProperty("credentials")[1].GetProperty("claims")[0].GetProperty("path")[1].GetString());
        Assert.False(query.TryGetProperty("credential_sets", out _));
    }

    [Fact]
    public async Task Several_groups_are_one_set_of_options()
    {
        var policy = ProofPolicy.AnyOf(ProofPolicy.AllOf(MdocClaim.AgeOver18, Site.Member), ProofPolicy.Require(Site.Resident));
        var query = (await _site.AskAsync(policy)).Jwt.Claims.GetProperty("dcql_query");
        Assert.Equal(3, query.GetProperty("credentials").GetArrayLength());
        Assert.Equal("""[{"options":[["f0","f1"],["f2"]]}]""", query.GetProperty("credential_sets").GetRawText());
    }

    [Theory]
    [InlineData(119, 200)]
    [InlineData(120, 404)]
    public async Task A_request_can_be_fetched_again_until_it_expires(int seconds, int status)
    {
        var asked = await _site.AskAsync();
        Assert.Equal(200, (await _site.Verifier.GetRequestObjectAsync(asked.RequestId)).Status);
        _site.Clock.Now += TimeSpan.FromSeconds(seconds);
        var reply = await _site.Verifier.GetRequestObjectAsync(asked.RequestId);
        Assert.Equal((status, status == 200 ? "application/oauth-authz-req+jwt" : "application/json"), (reply.Status, reply.ContentType));
    }

    [Fact]
    public async Task A_request_cannot_be_fetched_once_answered_or_by_another_id()
    {
        var asked = await _site.AskAsync();
        foreach (var id in new[] { "", "guess", asked.AnswerId, asked.Text("state"), asked.RequestId + "A" }) Assert.Equal(404, (await _site.Verifier.GetRequestObjectAsync(id)).Status);
        await asked.SendAsync(await asked.ProveAsync());
        Assert.Equal(404, (await _site.Verifier.GetRequestObjectAsync(asked.RequestId)).Status);
    }

    public static TheoryData<string> BadKeys => ["another host", "issuer", "ended", "ends too soon", "not started", "none"];

    [Theory, MemberData(nameof(BadKeys))]
    public async Task No_request_is_made_without_a_good_certificate(string problem)
    {
        Task<byte[]> Make(string host, DateTimeOffset from, DateTimeOffset to) => Certificates.CreateSiteAsync(TestKeys.Site, host, from, to);
        var (from, to) = (TestKeys.NotBefore, TestKeys.NotAfter);
        var certificate = problem switch
        {
            "another host" => await Make("other.example", from, to),
            "issuer" => await Certificates.CreateIssuerAsync(TestKeys.Site, "shop.example", from, to),
            "ended" => await Make("shop.example", from, TestKeys.Now.AddSeconds(-1)),
            "ends too soon" => await Make("shop.example", from, TestKeys.Now.AddSeconds(119)),
            "not started" => await Make("shop.example", from.AddDays(7), to),
            _ => null,
        };
        _site.Keys = new KeySet(certificate is null ? [] : [new CertifiedKey(TestKeys.Site, certificate)], []);
        await Assert.ThrowsAsync<InvalidOperationException>(() => _site.Verifier.CreateRequestAsync(Site.Session, Site.Over18, ProofFlow.SameDevice));
        Assert.Equal(0, _site.Store.Calls);
        _site.Keys = new KeySet([new CertifiedKey(TestKeys.Site, await Make("shop.example", from, TestKeys.Now.AddSeconds(120)))], []);
        await _site.AskAsync();
    }

    [Fact]
    public async Task The_health_check_fails_when_the_key_cannot_sign_and_says_why()
    {
        await _site.Verifier.CheckReadyAsync();
        var certificate = _site.Keys.Keys[0].CertificateDer;
        _site.Keys = new KeySet([new CertifiedKey(new RefusingKey(), certificate)], []);
        _site.Clock.Now += TimeSpan.FromMinutes(1);
        Assert.Equal("The key is off.", (await Assert.ThrowsAsync<SigningKeyException>(() => _site.Verifier.CheckReadyAsync())).Message);
        _site.Keys = new KeySet([], [certificate]);
        Assert.Contains("missing or disabled", (await Assert.ThrowsAsync<SigningKeyException>(() => _site.Verifier.CheckReadyAsync())).Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_health_check_fails_when_encryption_is_needed_and_broken(bool encrypts)
    {
        var verifier = new OpenIdVerifier(_site.Options with { EncryptAnswers = encrypts }, _site, _site, _site.Store, _site.Clock)
        {
            CheckEncryption = () => throw new PlatformNotSupportedException("No P-256."),
        };
        if (encrypts) Assert.Equal("No P-256.", (await Assert.ThrowsAsync<PlatformNotSupportedException>(() => verifier.CheckReadyAsync())).Message);
        else await verifier.CheckReadyAsync();
    }

    [Fact]
    public async Task The_health_check_tries_the_current_key_and_not_an_older_one()
    {
        var older = await Certificates.CreateSiteAsync(TestKeys.Issuer, "shop.example", TestKeys.NotBefore.AddDays(-70), TestKeys.NotAfter);
        var tried = new CountingKey(TestKeys.Issuer);
        _site.Keys = new KeySet([new CertifiedKey(tried, older), .. _site.Keys.Keys], []);
        await _site.Verifier.CheckReadyAsync();
        Assert.Equal(0, tried.Calls);
    }

    private sealed class CountingKey(ISigningKey inner) : ISigningKey
    {
        public int Calls { get; private set; }
        public byte[] PublicKey => inner.PublicKey;

        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default)
        {
            Calls++;
            return inner.SignAsync(message, ct);
        }
    }

    private sealed class RefusingKey : ISigningKey
    {
        public byte[] PublicKey => TestKeys.Site.PublicKey;
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => throw new SigningKeyException("The key is off.");
    }

    [Fact]
    public async Task Bad_arguments_are_refused()
    {
        var verifier = _site.Verifier;
        await Assert.ThrowsAsync<ArgumentNullException>(() => verifier.CreateRequestAsync(null!, Site.Over18, ProofFlow.SameDevice));
        await Assert.ThrowsAsync<ArgumentNullException>(() => verifier.CreateRequestAsync("s", null!, ProofFlow.SameDevice));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => verifier.CreateRequestAsync("s", Site.Over18, (ProofFlow)2));
        foreach (var session in new[] { "", new string('s', 1025) })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => verifier.CreateRequestAsync(session, Site.Over18, ProofFlow.SameDevice));
            await Assert.ThrowsAsync<ArgumentException>(() => verifier.CompleteAsync(session, Site.Over18, null));
        }
        await verifier.CreateRequestAsync(new string('s', 1024), Site.Over18, ProofFlow.SameDevice);
    }

    public static TheoryData<string, string, bool> Addresses => new()
    {
        { "Host", "shop.example", true }, { "Host", "other.example", false }, { "Host", "Shop.example", false }, { "Host", "shop.example:443", false },
        { "Host", "192.0.2.1", false }, { "Host", "", false },
        { "ResponseUriBase", "https://shop.example/r", true }, { "ResponseUriBase", "https://shop.example:8443/r", true }, { "ResponseUriBase", "http://shop.example/r", false },
        { "ResponseUriBase", "https://evil.example/r", false }, { "ResponseUriBase", "https://shop.example.evil.example/r", false }, { "ResponseUriBase", "https://shop.example/r/", false },
        { "ResponseUriBase", "https://shop.example/r?x=1", false }, { "ResponseUriBase", "https://shop.example/r#x", false }, { "ResponseUriBase", "https://shop.example@evil.example/r", false },
        { "ResponseUriBase", "/r", false }, { "ResponseUriBase", "", false },
        { "RequestUriBase", "https://cdn.example/r", true }, { "RequestUriBase", "http://shop.example/r", false }, { "RequestUriBase", "https://shop.example/r/", false }, { "RequestUriBase", "https://shop.example/r?x", false },
        { "ReturnUri", "https://www.shop.example/back?page=1", true }, { "ReturnUri", "http://shop.example/back", false }, { "ReturnUri", "https://shop.example/back#x", false }, { "ReturnUri", "javascript:alert(1)", false },
    };

    [Theory, MemberData(nameof(Addresses))]
    public void Addresses_are_checked_at_the_start(string option, string value, bool isAllowed)
    {
        var o = _site.Options;
        _site.Options = option switch
        {
            "Host" => o with { Host = value }, "ResponseUriBase" => o with { ResponseUriBase = value },
            "RequestUriBase" => o with { RequestUriBase = value }, _ => o with { ReturnUri = value },
        };
        if (isAllowed) _site.NewVerifier();
        else Assert.Throws<ArgumentException>(() => _site.NewVerifier());
    }

    [Theory]
    [InlineData(29, false)]
    [InlineData(30, true)]
    [InlineData(900, true)]
    [InlineData(901, false)]
    public void The_lifetime_has_limits(int seconds, bool isAllowed)
    {
        _site.Options = _site.Options with { RequestLifetime = TimeSpan.FromSeconds(seconds) };
        if (isAllowed) _site.NewVerifier();
        else Assert.Throws<ArgumentException>(() => _site.NewVerifier());
    }

    [Fact]
    public void Everything_it_needs_must_be_given()
    {
        Assert.Throws<ArgumentNullException>(() => new OpenIdVerifier(null!, _site, _site, _site.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdVerifier(_site.Options, null!, _site, _site.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdVerifier(_site.Options, _site, null!, _site.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdVerifier(_site.Options, _site, _site, null!));
    }

    [Fact]
    public void Only_the_contracts_types_are_public() =>
        Assert.Equal(["OpenIdVerifier", "OpenIdVerifierOptions", "ProofFailure", "ProofFlow", "ProofPolicy", "ProofRequest", "ProofResult", "ProvedFact"],
            typeof(OpenIdVerifier).Assembly.GetExportedTypes().Where(t => t.Namespace == "Bareproof.Verifier.OpenId").Select(t => t.Name).Order());
}
