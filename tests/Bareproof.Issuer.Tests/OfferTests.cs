using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Rules;
using Bareproof.Issuer.OpenId;
using Bareproof.Issuer.Tests.Support;

namespace Bareproof.Issuer.Tests;

public class OfferTests
{
    private readonly World _world = new();

    [Fact]
    public async Task The_link_is_the_contracts_example()
    {
        var offer = await _world.Issuer.CreateOfferAsync(World.User, "age_over_18");
        Assert.StartsWith("openid-credential-offer://?credential_offer=%7B", offer!.Link);
        var (code, json) = Wallet.ReadOffer(offer);
        Assert.Equal(43, code.Length);
        Assert.Matches("^[0-9]{8}$", offer.TransactionCode);
        Assert.Equal("{\"credential_issuer\":\"https://id.example\",\"credential_configuration_ids\":[\"age_over_18\"],\"grants\":{"
            + "\"urn:ietf:params:oauth:grant-type:pre-authorized_code\":{\"pre-authorized_code\":\"" + code
            + "\",\"tx_code\":{\"length\":8,\"input_mode\":\"numeric\"}}}}", json.GetRawText());
        Assert.DoesNotContain(offer.TransactionCode!, offer.Link);
        Assert.DoesNotContain(World.User, offer.Link);
        Assert.Equal("CredentialOffer", $"{offer}"); // Both values are secret, so neither may reach a log.
    }

    [Fact]
    public async Task Without_a_transaction_code_the_link_does_not_ask_for_one()
    {
        var offer = await _world.Issuer.CreateOfferAsync(World.User, "age_over_18", requireTransactionCode: false);
        Assert.Null(offer!.TransactionCode);
        Assert.DoesNotContain("tx_code", offer.Link);
        Assert.Equal(200, (await new Wallet(_world).RedeemAsync(offer)).Status);
    }

    [Fact]
    public async Task Every_offer_has_new_codes()
    {
        var offers = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => _world.Issuer.CreateOfferAsync(World.User, "age_over_18")));
        Assert.Equal(50, offers.Select(o => o!.Link).Distinct().Count());
        Assert.True(offers.Select(o => o!.TransactionCode).Distinct().Count() > 45);
    }

    [Fact]
    public async Task Nothing_is_offered_unless_the_fact_is_surely_true()
    {
        _world.Users["child"] = new UserAttributes().Set("birth_date", new DateOnly(2012, 1, 1));
        _world.Users["unknown"] = new UserAttributes();
        _world.Users["gone"] = null;
        foreach (var user in new[] { "child", "unknown", "gone", "never-existed" }) Assert.Null(await _world.Issuer.CreateOfferAsync(user, "age_over_18"));
        Assert.Empty(_world.Store.Written);
    }

    [Theory]
    [InlineData("0001-01-01", " ")]
    [InlineData("1753-01-01", "\u200B")] // SQL Server's first datetime. A zero width space.
    [InlineData("1899-12-30", "\uFEFF")] // Access. A byte order mark, which file imports leave behind.
    [InlineData("1900-01-01", "\u2800\u00AD")] // SQL Server for empty text. Blank braille and a soft hyphen.
    [InlineData("1904-01-01", " ")] // Excel for Mac. Under 125 years ago, so only the list of dates stops it.
    public async Task Nothing_is_offered_for_a_value_that_was_never_filled_in(string date, string country)
    {
        var joined = Fact.Define("early_member", 1, "example.club.facts.1", "Early member", Rule.OnOrBefore("joined", new DateOnly(2020, 1, 1)));
        var abroad = Fact.Define("abroad", 1, "example.club.facts.1", "Lives abroad", Rule.Not(Rule.Equal("country", "NZ")));
        _world.Options = new() { IssuerId = World.IssuerId, Facts = [World.Over18, joined, abroad] };
        _world.Users["blank"] = new UserAttributes().Set("birth_date", DateOnly.Parse(date)).Set("joined", DateOnly.Parse(date)).Set("country", country);
        _world.Users["filled"] = new UserAttributes().Set("birth_date", new DateOnly(1902, 12, 31)).Set("joined", new DateOnly(2019, 1, 1)).Set("country", "AU");
        foreach (var fact in new[] { World.Over18, joined, abroad })
        {
            Assert.Null(await _world.Issuer.CreateOfferAsync("blank", fact.Id));
            Assert.NotNull(await _world.Issuer.CreateOfferAsync("filled", fact.Id));
        }
    }

    [Fact]
    public async Task A_membership_that_ends_before_the_credential_would_is_not_offered()
    {
        // Issued on 22 December, credentials last until 11 January 00:00 UTC.
        foreach (var (until, isOffered) in new[] { (new DateOnly(2027, 1, 9), false), (new DateOnly(2027, 1, 13), true) })
        {
            _world.Users[World.User] = new UserAttributes().Set("member", true).Set("member_until", until);
            Assert.Equal(isOffered, await _world.Issuer.CreateOfferAsync(World.User, World.Member.Id) is not null);
        }
    }

    [Fact]
    public async Task Bad_arguments_and_outages_are_reported_to_the_app()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _world.Issuer.CreateOfferAsync(World.User, "age_over_21"));
        await Assert.ThrowsAsync<ArgumentNullException>(() => _world.Issuer.CreateOfferAsync(null!, "age_over_18"));
        await Assert.ThrowsAsync<ArgumentNullException>(() => _world.Issuer.CreateOfferAsync(World.User, null!));
        foreach (var user in new[] { "", new string('u', 257), "half\ud800" })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => _world.Issuer.CreateOfferAsync(user, "age_over_18"));
            await Assert.ThrowsAsync<ArgumentException>(() => _world.Issuer.StopUserAsync(user));
        }
        _world.Users[new string('u', 256)] = World.Adult();
        Assert.NotNull(await _world.Issuer.CreateOfferAsync(new string('u', 256), "age_over_18"));
        _world.AttributeFailure = new TimeoutException();
        await Assert.ThrowsAsync<TimeoutException>(() => _world.Issuer.CreateOfferAsync(World.User, "age_over_18"));
    }
}

public class OptionsAndMetadataTests
{
    private const string TooLong = "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:65535"; // 256 characters.
    private readonly World _world = new();

    [Theory]
    [InlineData(TooLong)]
    [InlineData("http://id.example")]
    [InlineData("https://id.example/")]
    [InlineData("https://id.example/path")]
    [InlineData("https://id.example.")]
    [InlineData("https://id.example?x=1")]
    [InlineData("https://id.example#x")]
    [InlineData("https://ID.example")]
    [InlineData("https://user@id.example")]
    [InlineData("https://@id.example")]
    [InlineData("id.example")]
    [InlineData("")]
    [InlineData(null)]
    public void Only_a_plain_https_issuer_id_is_allowed(string? id)
    {
        _world.Options = _world.Options with { IssuerId = id! };
        Assert.Throws<ArgumentException>(() => _world.NewIssuer());
    }

    public static TheoryData<string, Func<OpenIdIssuerOptions, int, OpenIdIssuerOptions>, int, int> Ranges => new()
    {
        { "weeks", (o, v) => o with { LifetimeWeeks = v }, 1, 12 },
        { "batch", (o, v) => o with { MaxBatchSize = v }, 1, 100 },
        { "perDay", (o, v) => o with { MaxBatchesPerDay = v }, 1, 1000 },
        { "refill", (o, v) => o with { RefillLifetime = TimeSpan.FromHours(v) }, 1, 366 * 24 },
    };

    [Theory, MemberData(nameof(Ranges), DisableDiscoveryEnumeration = true)]
    public void Numbers_have_limits(string name, Func<OpenIdIssuerOptions, int, OpenIdIssuerOptions> set, int min, int max)
    {
        Assert.NotNull(name);
        var valid = _world.Options;
        foreach (var (value, isAllowed) in new[] { (min - 1, false), (min, true), (max, true), (max + 1, false) })
        {
            _world.Options = set(valid, value);
            if (isAllowed) _world.NewIssuer();
            else Assert.Throws<ArgumentException>(() => _world.NewIssuer());
        }
    }

    [Fact]
    public void Facts_are_needed_and_must_have_different_names()
    {
        foreach (var facts in new Fact[][] { [], null!, [null!], [World.Over18, Fact.AgeAtLeast(18)] })
        {
            _world.Options = _world.Options with { Facts = facts };
            Assert.Throws<ArgumentException>(() => _world.NewIssuer());
        }
        _world.Options = _world.Options with { Facts = [World.Over18], NonceSecretName = "" };
        Assert.Throws<ArgumentException>(() => _world.NewIssuer());
    }

    [Fact]
    public async Task Changing_the_list_of_facts_later_changes_nothing()
    {
        var facts = new List<Fact> { World.Over18 };
        _world.Options = _world.Options with { Facts = facts };
        var issuer = _world.NewIssuer();
        facts.Clear();
        Assert.NotNull(await issuer.CreateOfferAsync(World.User, "age_over_18"));
    }

    [Fact]
    public void Everything_it_needs_must_be_given()
    {
        Assert.Throws<ArgumentNullException>(() => new OpenIdIssuer(null!, _world, _world, _world, _world.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdIssuer(_world.Options, null!, _world, _world, _world.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdIssuer(_world.Options, _world, null!, _world, _world.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdIssuer(_world.Options, _world, _world, null!, _world.Store));
        Assert.Throws<ArgumentNullException>(() => new OpenIdIssuer(_world.Options, _world, _world, _world, null!));
    }

    [Fact]
    public void Issuer_metadata_is_the_contracts_example()
    {
        _world.Options = _world.Options with { Facts = [World.Over18] };
        AssertJson("""
            {"credential_issuer":"https://id.example",
             "credential_endpoint":"https://id.example/credential",
             "nonce_endpoint":"https://id.example/nonce",
             "batch_credential_issuance":{"batch_size":20},
             "credential_configurations_supported":{"age_over_18":{
               "format":"mso_mdoc","doctype":"eu.europa.ec.av.1",
               "cryptographic_binding_methods_supported":["cose_key"],
               "credential_signing_alg_values_supported":[-49],
               "proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ML-DSA-65"]}},
               "bareproof_rule":"{\"rule\":\"age_at_least\",\"attribute\":\"birth_date\",\"years\":18}",
               "credential_metadata":{"display":[{"name":"Over 18"}],
                 "claims":[{"path":["eu.europa.ec.av.1","age_over_18"]}]}}}}
            """, _world.Issuer.GetIssuerMetadata());
    }

    [Fact]
    public void A_custom_fact_publishes_its_rule_exactly()
    {
        var fact = _world.Issuer.GetIssuerMetadata().AssertOk().GetProperty("credential_configurations_supported").GetProperty("member_v1");
        Assert.Equal(World.Member.Rule.CanonicalJson(), fact.GetProperty("bareproof_rule").GetString());
        Assert.Equal("example.club.facts.1", fact.GetProperty("doctype").GetString());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Server_metadata_is_the_contracts_example(bool allowRefills)
    {
        _world.Options = _world.Options with { AllowRefills = allowRefills };
        AssertJson("""
            {"issuer":"https://id.example","token_endpoint":"https://id.example/token",
             "grant_types_supported":["urn:ietf:params:oauth:grant-type:pre-authorized_code"REFRESH],
             "token_endpoint_auth_methods_supported":["none"],
             "dpop_signing_alg_values_supported":["ML-DSA-65"],
             "pre-authorized_grant_anonymous_access_supported":true}
            """.Replace("REFRESH", allowRefills ? ",\"refresh_token\"" : ""), _world.Issuer.GetServerMetadata());
    }

    [Fact]
    public async Task The_description_lists_retired_certificates_too()
    {
        var old = await Certificates.CreateIssuerAsync(Wallet.NewKey(), "Old", World.Monday.AddDays(-70), World.Monday.AddDays(30));
        _world.Keys = new KeySet(_world.Keys.Keys, [old]);
        var description = await _world.Issuer.GetDescriptionAsync();
        Assert.Equal((World.IssuerId, 2), (description.IssuerId, description.LifetimeWeeks));
        Assert.Equal([World.Certificate, old], description.Certificates);
        Assert.Equal(World.Certificate, description.CurrentCertificate(World.Start));
    }

    private static void AssertJson(string expected, ProtocolReply reply) =>
        Assert.True(JsonElement.DeepEquals(JsonElement.Parse(expected), reply.AssertOk()), reply.Body);
}
