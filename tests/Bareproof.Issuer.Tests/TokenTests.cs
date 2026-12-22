using System.Text;
using System.Text.Json.Nodes;
using Bareproof.Core.Rules;
using Bareproof.Issuer.Tests.Support;

namespace Bareproof.Issuer.Tests;

public class TokenTests
{
    private readonly World _world = new();
    private readonly Wallet _wallet;

    public TokenTests() => _wallet = new Wallet(_world);

    [Fact]
    public async Task A_code_gives_tokens_once()
    {
        var offer = await _wallet.OfferAsync();
        var reply = (await _wallet.RedeemAsync(offer)).AssertOk();
        Assert.Equal(["access_token", "token_type", "expires_in", "refresh_token"], reply.EnumerateObject().Select(p => p.Name));
        Assert.Equal(("DPoP", 600), (reply.GetProperty("token_type").GetString(), reply.GetProperty("expires_in").GetInt32()));
        (await _wallet.RedeemAsync(offer)).AssertError("invalid_grant");
    }

    [Fact]
    public async Task Without_refills_there_is_no_refresh_token_and_none_is_accepted()
    {
        await _wallet.RedeemAsync(await _wallet.OfferAsync());
        _world.Options = _world.Options with { AllowRefills = false };
        _wallet.Issuer = _world.NewIssuer();
        var reply = (await _wallet.RedeemAsync(await _wallet.OfferAsync())).AssertOk();
        Assert.False(reply.TryGetProperty("refresh_token", out _));
        (await _wallet.RefillAsync()).AssertError("unsupported_grant_type");
    }

    [Theory]
    [InlineData(299, true)]
    [InlineData(300, false)]
    public async Task A_code_lasts_five_minutes(int seconds, bool works)
    {
        var offer = await _wallet.OfferAsync();
        _world.Clock.Now += TimeSpan.FromSeconds(seconds);
        var reply = await _wallet.RedeemAsync(offer);
        if (works) reply.AssertOk();
        else reply.AssertError("invalid_grant");
    }

    [Fact]
    public async Task Authorization_details_are_returned_only_when_sent()
    {
        var form = Wallet.CodeForm(await _wallet.OfferAsync());
        form["authorization_details"] = """[{"type":"openid_credential","credential_configuration_id":"age_over_18"}]""";
        var reply = (await _wallet.SendTokenAsync(form)).AssertOk();
        Assert.Equal("""[{"type":"openid_credential","credential_configuration_id":"age_over_18","credential_identifiers":["age_over_18"]}]""",
            reply.GetProperty("authorization_details").GetRawText());
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("[{}]")]
    [InlineData("[1]")]
    [InlineData("""[{"type":"other","credential_configuration_id":"age_over_18"}]""")]
    [InlineData("""[{"type":"openid_credential"}]""")]
    [InlineData("""[{"type":"openid_credential","credential_configuration_id":"member_v1"}]""")]
    [InlineData("""[{"type":"openid_credential","credential_configuration_id":"age_over_18"},{"type":"openid_credential","credential_configuration_id":"age_over_18"}]""")]
    [InlineData("""[{"type":"openid_credential","credential_configuration_id":"age_over_18"}],"more":1""")]
    [InlineData("""[{"type":"openid_credential","credential_configuration_id":"age_over_18"}]}""")]
    [InlineData("""[{"type":"openid_credential","type":"openid_credential","credential_configuration_id":"age_over_18"}]""")]
    public async Task Bad_authorization_details_are_refused_and_the_code_survives(string details)
    {
        var form = Wallet.CodeForm(await _wallet.OfferAsync());
        form["authorization_details"] = details;
        (await _wallet.SendTokenAsync(form)).AssertError("invalid_request");
        form.Remove("authorization_details");
        (await _wallet.SendTokenAsync(form)).AssertOk();
    }

    [Theory]
    [InlineData("application/x-www-form-urlencoded; charset=UTF-8", true)]
    [InlineData("application/x-www-form-urlencoded;charset=iso-8859-1", true)]
    [InlineData("APPLICATION/X-WWW-FORM-URLENCODED", true)]
    [InlineData("application/x-www-form-urlencoded,application/x-www-form-urlencoded", true)] // Multipaz sends it twice.
    [InlineData("application/x-www-form-urlencoded; charset=UTF-8, application/x-www-form-urlencoded", true)]
    [InlineData("application/x-www-form-urlencoded, application/json", false)]
    [InlineData("application/json", false)]
    [InlineData("application/x-www-form-urlencodedx", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public async Task The_content_type_must_be_a_form(string? contentType, bool isAllowed)
    {
        var reply = await _wallet.SendTokenAsync(Wallet.CodeForm(await _wallet.OfferAsync()), contentType: contentType);
        if (isAllowed) reply.AssertOk();
        else reply.AssertError("invalid_request");
    }

    [Theory]
    [InlineData("&grant_type=refresh_token")] // Repeated.
    [InlineData("&x=1&x=1")]
    [InlineData("&%78=1&x=1")]
    [InlineData("&x")]
    [InlineData("&")]
    [InlineData("&x=%")]
    [InlineData("&x=%4")]
    [InlineData("&x=%zz")]
    [InlineData("&x=%ff")]
    [InlineData("&x=%ed%a0%80")]
    public async Task Malformed_forms_are_refused(string extra)
    {
        var body = Encoding.ASCII.GetString(Wallet.Encode(Wallet.CodeForm(await _wallet.OfferAsync())));
        (await _world.Issuer.TokenAsync(Wallet.FormType, Encoding.ASCII.GetBytes(body + extra), [await _wallet.TokenDpop().SignAsync(_wallet.DpopKey)])).AssertError("invalid_request");
        (await _world.Issuer.TokenAsync(Wallet.FormType, Encoding.ASCII.GetBytes(body), [await _wallet.TokenDpop().SignAsync(_wallet.DpopKey)])).AssertOk();
    }

    [Fact]
    public async Task Forms_have_a_size_limit_and_a_field_limit()
    {
        var form = Wallet.CodeForm(await _wallet.OfferAsync());
        form["client_id"] = "ignored";
        form["x"] = "";
        form["x"] = new string('a', 16 * 1024 - Wallet.Encode(form).Length + 1);
        (await _wallet.SendTokenAsync(form)).AssertError("invalid_request");
        form["x"] = form["x"][1..];
        (await _wallet.SendTokenAsync(form)).AssertOk();

        var many = string.Join('&', Enumerable.Range(0, 65).Select(i => $"f{i}=1"));
        (await _world.Issuer.TokenAsync(Wallet.FormType, Encoding.ASCII.GetBytes(many), [])).AssertError("invalid_request");
        Assert.Contains("too many", _world.LastRefusal.Detail);
    }

    [Theory]
    [InlineData("grant_type", null, "invalid_request")]
    [InlineData("grant_type", "authorization_code", "unsupported_grant_type")]
    [InlineData("grant_type", "", "unsupported_grant_type")]
    [InlineData("grant_type", "refresh_token", "invalid_request")] // Has a code, but no refresh token.
    [InlineData("pre-authorized_code", null, "invalid_request")]
    [InlineData("pre-authorized_code", "", "invalid_grant")]
    [InlineData("pre-authorized_code", "guess", "invalid_grant")]
    [InlineData("tx_code", null, "invalid_request")]
    [InlineData("tx_code", "", "invalid_grant")]
    public async Task Each_wrong_field_has_its_own_error(string field, string? value, string error)
    {
        var form = Wallet.CodeForm(await _wallet.OfferAsync());
        if (value is null) form.Remove(field);
        else form[field] = value;
        (await _wallet.SendTokenAsync(form)).AssertError(error);
    }

    [Fact]
    public async Task A_transaction_code_that_was_not_asked_for_is_refused()
    {
        var form = Wallet.CodeForm(await _wallet.OfferAsync(withCode: false));
        form["tx_code"] = "12345678";
        (await _wallet.SendTokenAsync(form)).AssertError("invalid_request");
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(3, false)]
    public async Task Three_wrong_transaction_codes_end_the_offer(int wrong, bool works)
    {
        var offer = await _wallet.OfferAsync();
        for (var i = 0; i < wrong; i++) (await _wallet.SendTokenAsync(WrongCode(offer))).AssertError("invalid_grant");
        var reply = await _wallet.RedeemAsync(offer);
        if (works) reply.AssertOk();
        else reply.AssertError("invalid_grant");
    }

    [Fact]
    public async Task At_most_three_guesses_are_compared_even_in_parallel_on_two_servers()
    {
        var offer = await _wallet.OfferAsync();
        var second = new Wallet(_world) { Issuer = _world.NewIssuer() };
        await Task.WhenAll(Enumerable.Range(0, 40).Select(i => Task.Run(() => (i % 2 == 0 ? _wallet : second).SendTokenAsync(WrongCode(offer)))));
        Assert.Equal(3, _world.Refusals.Count(r => r.Detail == "The tx_code is wrong."));
        Assert.Equal(37, _world.Refusals.Count(r => r.Detail.Contains("too many")));
        (await _wallet.RedeemAsync(offer)).AssertError("invalid_grant");
    }

    [Fact]
    public async Task Failures_after_a_right_code_do_not_count_as_wrong_guesses()
    {
        var offer = await _wallet.OfferAsync();
        _world.AttributeFailure = new TimeoutException();
        for (var i = 0; i < 5; i++) (await _wallet.RedeemAsync(offer)).AssertError("temporarily_unavailable", 503);
        _world.AttributeFailure = null;
        (await _wallet.RedeemAsync(offer)).AssertOk();
    }

    [Fact]
    public async Task A_code_used_many_times_at_once_works_once()
    {
        for (var round = 0; round < 5; round++)
        {
            var offer = await _wallet.OfferAsync(withCode: false);
            var wallets = Enumerable.Range(0, 20).Select(i => new Wallet(_world) { Issuer = _world.NewIssuer() }).ToArray();
            var replies = await Task.WhenAll(wallets.Select(w => Task.Run(() => w.RedeemAsync(offer))));
            Assert.Single(replies, r => r.Status == 200);
        }
    }

    [Fact]
    public async Task A_code_is_refused_once_the_fact_is_no_longer_true()
    {
        var offer = await _wallet.OfferAsync();
        _world.Users[World.User] = new UserAttributes();
        (await _wallet.RedeemAsync(offer)).AssertError("invalid_grant");
    }

    private static Dictionary<string, string> WrongCode(Issuer.OpenId.CredentialOffer offer)
    {
        var form = Wallet.CodeForm(offer);
        form["tx_code"] = offer.TransactionCode == "00000000" ? "00000001" : "00000000";
        return form;
    }
}

public class RefillTests
{
    private readonly World _world = new();

    [Fact]
    public async Task A_refresh_token_gives_more_batches_and_is_not_replaced()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await wallet.SendCredentialAsync()).AssertOk();
        for (var i = 0; i < 3; i++)
        {
            _world.Clock.Now += TimeSpan.FromDays(7);
            Assert.False((await wallet.RefillAsync()).AssertOk().TryGetProperty("refresh_token", out _));
            (await wallet.SendCredentialAsync()).AssertOk();
            (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
        }
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, false)]
    public async Task It_lasts_ninety_days(int seconds, bool works)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.Clock.Now += TimeSpan.FromDays(90) + TimeSpan.FromSeconds(seconds);
        var reply = await wallet.RefillAsync();
        if (works) reply.AssertOk();
        else reply.AssertError("invalid_grant");
    }

    [Fact]
    public async Task It_works_only_with_its_own_key()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await new Wallet(_world).RefillAsync(wallet.RefreshToken)).AssertError("invalid_grant");
        Assert.Contains("another key", _world.LastRefusal.Detail);
        (await wallet.RefillAsync()).AssertOk();
    }

    [Fact]
    public async Task Tokens_and_codes_cannot_stand_in_for_each_other()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await wallet.RefillAsync(wallet.AccessToken)).AssertError("invalid_grant");
        (await wallet.SendTokenAsync(new() { ["grant_type"] = Wallet.CodeGrant, ["pre-authorized_code"] = wallet.RefreshToken! })).AssertError("invalid_grant");
        wallet.AccessToken = wallet.RefreshToken;
        (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
    }

    public static TheoryData<string> Changes => ["gone", "false", "unknown"];

    [Theory, MemberData(nameof(Changes))]
    public async Task A_refill_reads_the_user_again_and_ends_for_good_if_the_fact_is_not_true(string change)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.Users[World.User] = change switch
        {
            "gone" => null,
            "false" => new UserAttributes().Set("birth_date", new DateOnly(2015, 1, 1)),
            _ => new UserAttributes(),
        };
        (await wallet.RefillAsync()).AssertError("invalid_grant");
        _world.Users[World.User] = World.Adult();
        (await wallet.RefillAsync()).AssertError("invalid_grant");
    }

    [Fact]
    public async Task An_outage_does_not_end_refills()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.AttributeFailure = new TimeoutException();
        (await wallet.RefillAsync()).AssertError("temporarily_unavailable", 503);
        _world.AttributeFailure = null;
        (await wallet.RefillAsync()).AssertOk();
    }

    [Fact]
    public async Task A_fact_that_is_no_longer_offered_cannot_be_refilled()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.Options = _world.Options with { Facts = [World.Member] };
        wallet.Issuer = _world.NewIssuer();
        (await wallet.RefillAsync()).AssertError("invalid_grant");
        (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
    }
}

public class DpopTests
{
    private readonly World _world = new();

    /// <summary>Changes that both endpoints must refuse.</summary>
    public static TheoryData<string> Changes =>
    [
        "typ", "signature", "no key", "another key", "private key", "p256 key", "htm", "htm missing", "htu", "htu query", "htu missing",
        "too old", "too new", "iat missing", "iat text", "iat fraction", "iat negative", "iat huge", "jti missing", "jti empty", "jti long", "jti number", "garbage",
    ];

    private static Jwt Change(Jwt jwt, string change, DateTimeOffset now)
    {
        var iat = now.ToUnixTimeSeconds();
        switch (change)
        {
            case "typ": jwt.Type = "jwt"; return jwt;
            case "signature": jwt.Change = Jwt.DamageSignature; return jwt;
            case "no key": jwt.LeaveOutKey = true; return jwt;
            case "another key": jwt.Jwk = Core.Jose.Jwk.FromPublicKey(Wallet.NewKey().PublicKey); return jwt;
            case "private key": jwt.Jwk = Core.Jose.Jwk.FromPublicKey(Wallet.NewKey().PublicKey); jwt.Jwk["priv"] = "AA"; return jwt;
            case "p256 key": jwt.Jwk = new JsonObject { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = "AA", ["y"] = "AA" }; return jwt;
            case "garbage": jwt.Change = _ => "a.b.c"; return jwt;
            default:
                var (claim, value) = change switch
                {
                    "htm" => ("htm", "GET"),
                    "htm missing" => ("htm", null),
                    "htu" => ("htu", "https://id.example/nonce"),
                    "htu query" => ("htu", jwt.Claims["htu"] + "?a=1"),
                    "htu missing" => ("htu", null),
                    "too old" => ("iat", iat - 300),
                    "too new" => ("iat", iat + 301),
                    "iat missing" => ("iat", null),
                    "iat text" => ("iat", $"{iat}"),
                    "iat fraction" => ("iat", iat + 0.5),
                    "iat negative" => ("iat", -1),
                    "iat huge" => ("iat", long.MaxValue),
                    "jti missing" => ("jti", null),
                    "jti empty" => ("jti", ""),
                    "jti long" => ("jti", new string('j', 129)),
                    "jti number" => ("jti", (JsonNode?)5),
                    _ => throw new ArgumentException(change),
                };
                return jwt.With(claim, value);
        }
    }

    [Theory, MemberData(nameof(Changes))]
    public async Task A_wrong_proof_is_refused_on_a_token_request_and_the_code_survives(string change)
    {
        var wallet = new Wallet(_world);
        var form = Wallet.CodeForm(await wallet.OfferAsync());
        (await wallet.SendTokenAsync(form, Change(wallet.TokenDpop(), change, _world.Clock.Now))).AssertError("invalid_dpop_proof");
        (await wallet.SendTokenAsync(form)).AssertOk();
    }

    [Theory, MemberData(nameof(Changes))]
    public async Task A_wrong_proof_is_refused_on_a_credential_request_and_the_token_survives(string change)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await wallet.SendCredentialAsync(dpop: Change(wallet.CredentialDpop(), change, _world.Clock.Now))).AssertError("invalid_dpop_proof", 401);
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Theory]
    [InlineData(-299)]
    [InlineData(300)]
    public async Task Clocks_may_differ_by_five_minutes(int seconds)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var iat = _world.Clock.Now.ToUnixTimeSeconds() + seconds;
        (await wallet.SendCredentialAsync(dpop: wallet.CredentialDpop().With("iat", iat).With("jti", new string('j', 128)))).AssertOk();
    }

    [Fact]
    public async Task There_must_be_exactly_one_header()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var form = Wallet.Encode(Wallet.CodeForm(await wallet.OfferAsync()));
        var proof = await wallet.TokenDpop().SignAsync(wallet.DpopKey);
        (await _world.Issuer.TokenAsync(Wallet.FormType, form, [])).AssertError("invalid_dpop_proof");
        (await _world.Issuer.TokenAsync(Wallet.FormType, form, [proof, proof])).AssertError("invalid_dpop_proof");
        (await _world.Issuer.CredentialAsync("application/json", default, [$"DPoP {wallet.AccessToken}"], [])).AssertError("invalid_dpop_proof", 401);
    }

    [Fact]
    public async Task A_proof_works_once_for_as_long_as_it_could_be_accepted()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var signed = await wallet.TokenDpop().With("iat", _world.Clock.Now.ToUnixTimeSeconds() + 300).SignAsync(wallet.DpopKey);
        Task<Core.ProtocolReply> Send(string proof) => _world.Issuer.TokenAsync(Wallet.FormType,
            Wallet.Encode(new() { ["grant_type"] = "refresh_token", ["refresh_token"] = wallet.RefreshToken! }), [proof]);

        (await Send(signed)).AssertOk();
        foreach (var seconds in new[] { 0, 299, 301, 599, 600 })
        {
            _world.Clock.Now = World.Start.AddSeconds(seconds);
            (await Send(signed)).AssertError("invalid_dpop_proof");
        }
    }

    [Fact]
    public async Task A_proof_sent_many_times_at_once_works_once()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var signed = await wallet.TokenDpop().SignAsync(wallet.DpopKey);
        var form = Wallet.Encode(new() { ["grant_type"] = "refresh_token", ["refresh_token"] = wallet.RefreshToken! });
        var replies = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => Task.Run(() => _world.NewIssuer().TokenAsync(Wallet.FormType, form, [signed]))));
        Assert.Single(replies, r => r.Status == 200);
    }

    [Fact]
    public async Task Two_keys_may_use_the_same_jti()
    {
        foreach (var wallet in new[] { new Wallet(_world), new Wallet(_world) })
            (await wallet.SendTokenAsync(Wallet.CodeForm(await wallet.OfferAsync()), wallet.TokenDpop().With("jti", "1"))).AssertOk();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("wrong")]
    public async Task A_credential_request_must_name_its_token(string? ath)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await wallet.SendCredentialAsync(dpop: wallet.CredentialDpop().With("ath", ath))).AssertError("invalid_dpop_proof", 401);
    }

    [Fact]
    public async Task Strangers_cannot_fill_the_store()
    {
        var wallet = new Wallet(_world) { AccessToken = "made-up", RefreshToken = "made-up" };
        (await wallet.RefillAsync()).AssertError("invalid_grant");
        (await wallet.SendTokenAsync(new() { ["grant_type"] = Wallet.CodeGrant, ["pre-authorized_code"] = "made-up" })).AssertError("invalid_grant");
        (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
        await wallet.NonceAsync();
        Assert.Equal(3, _world.Store.Calls); // Three lookups, and no writes.
    }
}
