using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Issuer.Tests.Support;

namespace Bareproof.Issuer.Tests;

public class CredentialTests
{
    private readonly World _world = new();

    [Fact]
    public async Task A_batch_has_one_good_credential_for_each_key_in_order()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var keys = Enumerable.Range(0, 20).Select(_ => Wallet.NewKey()).ToArray();
        var reply = (await wallet.SendCredentialAsync(await BodyAsync(wallet, keys))).AssertOk();

        Assert.Equal(["credentials"], reply.EnumerateObject().Select(p => p.Name));
        var credentials = Read(reply);
        Assert.Equal(keys.Select(k => k.PublicKey), credentials.Select(c => c.DevicePublicKey));
        foreach (var credential in credentials)
        {
            Assert.True(credential.VerifyIssuer());
            Assert.Equal(MdocClaim.AgeOver18, credential.RequireProfile());
            Assert.Equal(World.Certificate, credential.CertificateDer);
            Assert.Equal(ValidityPeriod.For(World.Start, 2), credential.Validity);
        }
        Assert.Equal(20, credentials.Select(c => Convert.ToHexString(c.Items[0].Random)).Distinct().Count());
    }

    [Fact]
    public async Task A_custom_fact_can_be_issued()
    {
        var wallet = await Wallet.ReadyAsync(_world, World.Member);
        var reply = await wallet.SendCredentialAsync(await wallet.BodyAsync(fact: World.Member));
        Assert.All(Read(reply.AssertOk()), c => Assert.Equal(World.Member.Claim, c.RequireProfile()));
    }

    [Fact]
    public async Task The_token_works_for_one_batch()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await wallet.SendCredentialAsync()).AssertOk();
        (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
    }

    [Theory]
    [InlineData(599, true)]
    [InlineData(600, false)]
    public async Task The_token_lasts_ten_minutes(int seconds, bool works)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.Clock.Now += TimeSpan.FromSeconds(seconds);
        var reply = await wallet.SendCredentialAsync();
        if (works) reply.AssertOk();
        else reply.AssertError("invalid_token", 401);
    }

    [Fact]
    public async Task A_stolen_token_does_not_work_with_another_key()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await new Wallet(_world) { AccessToken = wallet.AccessToken }.SendCredentialAsync()).AssertError("invalid_token", 401);
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Theory]
    [InlineData("Bearer {0}", false)]
    [InlineData("{0}", false)]
    [InlineData("", false)]
    [InlineData("DPoP", false)]
    [InlineData("DPoP {0}", true)]
    [InlineData("dpop {0}", true)]
    public async Task The_authorization_header_must_carry_a_dpop_token(string format, bool isAllowed)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var reply = await wallet.SendCredentialAsync(authorization: string.Format(format, wallet.AccessToken));
        if (isAllowed) reply.AssertOk();
        else reply.AssertError("invalid_token", 401);
        foreach (var headers in new string[][] { [], [$"DPoP {wallet.AccessToken}", $"DPoP {wallet.AccessToken}"] })
            (await _world.Issuer.CredentialAsync("application/json", default, headers, [])).AssertError("invalid_token", 401);
    }

    [Fact]
    public async Task Many_requests_at_once_get_one_batch()
    {
        for (var round = 0; round < 3; round++)
        {
            var wallet = await Wallet.ReadyAsync(_world);
            var other = _world.NewIssuer();
            var replies = await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Task.Run(async () =>
                await new Request(wallet, await wallet.BodyAsync()).SendAsync(i % 2 == 0 ? _world.Issuer : other))));
            Assert.Single(replies, r => r.Status == 200);
        }
    }

    [Theory]
    [InlineData("text/plain", "invalid_credential_request")]
    [InlineData("application/jsonx", "invalid_credential_request")]
    public async Task The_body_must_be_json(string contentType, string error)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        (await wallet.SendCredentialAsync(contentType: contentType)).AssertError(error);
        (await wallet.SendCredentialAsync(contentType: "application/json; charset=utf-8")).AssertOk();
    }

    public static TheoryData<string, string> Bodies => new()
    {
        { "", "invalid_credential_request" },
        { "[]", "invalid_credential_request" },
        { "{", "invalid_credential_request" },
        { "{}", "invalid_credential_request" },
        { """{"proofs":<PROOFS>}""", "invalid_credential_request" },
        { """{"credential_configuration_id":"age_over_18","credential_identifier":"age_over_18","proofs":<PROOFS>}""", "invalid_credential_request" },
        { """{"credential_configuration_id":"age_over_18","credential_configuration_id":"age_over_18","proofs":<PROOFS>}""", "invalid_credential_request" },
        { """{"credential_configuration_id":"member_v1","proofs":<PROOFS>}""", "unknown_credential_configuration" },
        { """{"credential_configuration_id":1,"proofs":<PROOFS>}""", "unknown_credential_configuration" },
        { """{"credential_identifier":"member_v1","proofs":<PROOFS>}""", "unknown_credential_identifier" },
        { """{"credential_identifier":"age_over_18"}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proof":{"proof_type":"jwt"}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":[]}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{"jwt":[]}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{"jwt":[1]}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{"jwt":"x"}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{"jwt":["x"],"attestation":["x"]}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{"attestation":["x"],"jwt":<JWTS>}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":{"jwt":<JWTS>}}""", "" },
        { """{"credential_identifier":"age_over_18","proofs":{"attestation":["x"]}}""", "invalid_proof" },
        { """{"credential_identifier":"age_over_18","proofs":<PROOFS>,"unknown":{"is":"ignored"}}""", "" },
        { """{"credential_configuration_id":"age_over_18","proofs":<PROOFS>}""", "" },
    };

    [Theory, MemberData(nameof(Bodies))]
    public async Task Each_wrong_body_has_its_own_error_and_the_token_survives(string body, string error)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var proofs = (await wallet.BodyAsync())["proofs"]!;
        body = body.Replace("<PROOFS>", proofs.ToJsonString()).Replace("<JWTS>", proofs["jwt"]!.ToJsonString());
        var reply = await _world.Issuer.CredentialAsync("application/json", Encoding.UTF8.GetBytes(body),
            [$"DPoP {wallet.AccessToken}"], [await wallet.CredentialDpop().SignAsync(wallet.DpopKey)]);
        if (error == "") { reply.AssertOk(); return; }
        reply.AssertError(error);
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Fact]
    public async Task The_body_has_a_size_limit()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var body = await wallet.BodyAsync();
        body["x"] = "";
        body["x"] = new string('a', 1024 * 1024 - body.ToJsonString().Length + 1);
        (await wallet.SendCredentialAsync(body)).AssertError("invalid_credential_request");
        body["x"] = body["x"]!.GetValue<string>()[1..];
        (await wallet.SendCredentialAsync(body)).AssertOk();
    }

    /// <summary>A host asks this before it reads a large body, so it must agree with the full check.</summary>
    [Theory]
    [InlineData("no token")]
    [InlineData("two tokens")]
    [InlineData("bearer")]
    [InlineData("unknown token")]
    [InlineData("used token")]
    [InlineData("expired token")]
    [InlineData("another key")]
    [InlineData("no proof")]
    [InlineData("proof for another address")]
    public async Task Without_a_working_token_nothing_need_be_read(string problem)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        if (problem == "used token") (await wallet.SendCredentialAsync()).AssertOk();
        if (problem == "expired token") _world.Clock.Now += TimeSpan.FromMinutes(10);
        if (problem == "unknown token") wallet.AccessToken = "x";
        string[] authorization = problem switch
        {
            "no token" => [],
            "two tokens" => [$"DPoP {wallet.AccessToken}", $"DPoP {wallet.AccessToken}"],
            "bearer" => [$"Bearer {wallet.AccessToken}"],
            _ => [$"DPoP {wallet.AccessToken}"],
        };
        var proof = problem == "proof for another address" ? wallet.TokenDpop() : wallet.CredentialDpop();
        string[] dpop = problem == "no proof" ? [] : [await proof.SignAsync(problem == "another key" ? Wallet.NewKey() : wallet.DpopKey)];
        var body = Encoding.UTF8.GetBytes((await wallet.BodyAsync()).ToJsonString());

        var early = await _world.Issuer.RefuseWithoutTokenAsync(authorization, dpop);
        Assert.Equal(401, early!.Status);
        Assert.Equal(await _world.Issuer.CredentialAsync("application/json", body, authorization, dpop), early);
    }

    [Fact]
    public async Task Checking_the_token_early_uses_nothing_up()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        string[] authorization = [$"DPoP {wallet.AccessToken}"], dpop = [await wallet.CredentialDpop().SignAsync(wallet.DpopKey)];
        var marks = _world.Store.Marks;
        for (var i = 0; i < 50; i++) Assert.Null(await _world.Issuer.RefuseWithoutTokenAsync(authorization, dpop));
        Assert.Equal(marks, _world.Store.Marks);
        (await _world.Issuer.CredentialAsync("application/json", Encoding.UTF8.GetBytes((await wallet.BodyAsync()).ToJsonString()), authorization, dpop)).AssertOk();
    }

    [Fact]
    public async Task Someone_who_turns_18_before_the_credential_expires_must_wait()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.Users[World.User] = new UserAttributes().Set("birth_date", new DateOnly(2008, 12, 23)); // 18 tomorrow.
        (await wallet.SendCredentialAsync()).AssertError("credential_request_denied");
    }

    [Theory]
    [InlineData("gone")]
    [InlineData("unknown")]
    [InlineData("false")]
    public async Task The_user_is_read_again_just_before_signing(string change)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.Users[World.User] = change switch { "gone" => null, "unknown" => new(), _ => new UserAttributes().Set("birth_date", new DateOnly(2015, 1, 1)) };
        (await wallet.SendCredentialAsync()).AssertError("credential_request_denied");
    }

    [Fact]
    public async Task A_stopped_user_gets_no_more()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var offer = await wallet.OfferAsync();
        await _world.NewIssuer().StopUserAsync(World.User);
        (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
        (await wallet.RefillAsync()).AssertError("invalid_grant");
        (await wallet.RedeemAsync(offer)).AssertError("invalid_grant");
    }

    [Fact]
    public async Task Stopping_one_user_leaves_others_alone()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        await _world.Issuer.StopUserAsync("someone-else");
        (await wallet.SendCredentialAsync()).AssertOk();
        (await wallet.RefillAsync()).AssertOk();
    }

    internal static async Task<JsonObject> BodyAsync(Wallet wallet, params SoftwareSigningKey[] keys)
    {
        var nonce = await wallet.NonceAsync();
        return Wallet.BodyFor([.. await Task.WhenAll(keys.Select(async k => (JsonNode?)await wallet.Proof(nonce).SignAsync(k)))]);
    }

    internal static IssuerSigned[] Read(JsonElement reply) =>
        [.. reply.GetProperty("credentials").EnumerateArray().Select(c => IssuerSigned.Parse(Base64Url.Decode(c.GetProperty("credential").GetString()!)))];

    /// <summary>One signed request, sent to any server.</summary>
    internal sealed record Request(Wallet Wallet, JsonObject Body)
    {
        public async Task<ProtocolReply> SendAsync(OpenId.OpenIdIssuer issuer) => await issuer.CredentialAsync("application/json",
            Encoding.UTF8.GetBytes(Body.ToJsonString()), [$"DPoP {Wallet.AccessToken}"], [await Wallet.CredentialDpop().SignAsync(Wallet.DpopKey)]);
    }
}

public class KeyProofTests
{
    private readonly World _world = new();

    public static TheoryData<string, string> Changes => new()
    {
        { "typ", "invalid_proof" }, { "signature", "invalid_proof" }, { "no key", "invalid_proof" }, { "another key", "invalid_proof" },
        { "private key", "invalid_proof" }, { "garbage", "invalid_proof" }, { "too long", "invalid_proof" },
        { "aud", "invalid_proof" }, { "aud missing", "invalid_proof" }, { "aud list", "invalid_proof" },
        { "too old", "invalid_proof" }, { "too new", "invalid_proof" }, { "iat missing", "invalid_proof" },
        { "nonce missing", "invalid_proof" }, { "nonce empty", "invalid_nonce" }, { "nonce other", "invalid_nonce" }, { "nonce forged", "invalid_nonce" },
    };

    /// <summary>The bad proof comes second, after a good one. The whole batch must be refused.</summary>
    [Theory, MemberData(nameof(Changes))]
    public async Task One_bad_proof_refuses_the_batch_and_the_token_and_nonce_survive(string change, string error)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var nonce = await wallet.NonceAsync();
        var bad = wallet.Proof(nonce);
        var iat = _world.Clock.Now.ToUnixTimeSeconds();
        switch (change)
        {
            case "typ": bad.Type = "jwt"; break;
            case "signature": bad.Change = Jwt.DamageSignature; break;
            case "no key": bad.LeaveOutKey = true; break;
            case "another key": bad.Jwk = Jwk.FromPublicKey(Wallet.NewKey().PublicKey); break;
            case "private key": var key = Jwk.FromPublicKey(Wallet.NewKey().PublicKey); key["priv"] = "AA"; bad.Jwk = key; break;
            case "garbage": bad.Change = _ => "..."; break;
            case "too long": bad.With("x", new string('x', 16 * 1024)); break;
            case "aud": bad.With("aud", "https://other.example"); break;
            case "aud missing": bad.With("aud", null); break;
            case "aud list": bad.With("aud", new JsonArray(World.IssuerId)); break;
            case "too old": bad.With("iat", iat - 300); break;
            case "too new": bad.With("iat", iat + 301); break;
            case "iat missing": bad.With("iat", null); break;
            case "nonce missing": bad.With("nonce", null); break;
            case "nonce empty": bad.With("nonce", ""); break;
            case "nonce other": bad.With("nonce", await wallet.NonceAsync()); break;
            case "nonce forged": bad.With("nonce", Base64Url.Encode(new byte[56])); break;
            default: throw new ArgumentException(change);
        }
        var good = await wallet.Proof(nonce).SignAsync(Wallet.NewKey());
        (await wallet.SendCredentialAsync(Wallet.BodyFor([good, await bad.SignAsync(Wallet.NewKey())]))).AssertError(error);
        (await wallet.SendCredentialAsync(Wallet.BodyFor([good]))).AssertOk();
    }

    [Fact]
    public async Task A_wallet_identifier_in_a_proof_is_ignored()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var proof = await wallet.Proof(await wallet.NonceAsync()).With("iss", "a-wallet").SignAsync(Wallet.NewKey());
        (await wallet.SendCredentialAsync(Wallet.BodyFor([proof]))).AssertOk();
    }

    [Fact]
    public async Task Keys_must_differ_from_each_other_and_from_the_dpop_key()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var key = Wallet.NewKey();
        (await wallet.SendCredentialAsync(await CredentialTests.BodyAsync(wallet, key, Wallet.NewKey(), key))).AssertError("invalid_proof");
        (await wallet.SendCredentialAsync(await CredentialTests.BodyAsync(wallet, wallet.DpopKey))).AssertError("invalid_proof");
        (await wallet.SendCredentialAsync(await CredentialTests.BodyAsync(wallet, key))).AssertOk();
    }

    [Theory]
    [InlineData(3, true)]
    [InlineData(4, false)]
    public async Task A_batch_has_a_size_limit(int count, bool isAllowed)
    {
        _world.Options = _world.Options with { MaxBatchSize = 3 };
        var wallet = await Wallet.ReadyAsync(_world);
        var reply = await wallet.SendCredentialAsync(await wallet.BodyAsync(count));
        if (isAllowed) reply.AssertOk();
        else reply.AssertError("invalid_proof");
    }
}

public class NonceTests
{
    private readonly World _world = new();

    [Fact]
    public async Task A_nonce_has_the_contracts_layout()
    {
        var bytes = Base64Url.Decode(await new Wallet(_world).NonceAsync());
        Assert.Equal(56, bytes.Length);
        Assert.Equal(World.Start.AddMinutes(5).ToUnixTimeSeconds(), System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(bytes.AsSpan(16, 8)));
        byte[] signed = [.. "bareproof-nonce"u8, .. "https://id.example"u8, .. bytes[..24]];
        Assert.Equal(System.Security.Cryptography.HMACSHA256.HashData(_world.NonceKeys[0], signed), bytes[24..]);
        Assert.Equal(0, _world.Store.Calls);
    }

    [Theory]
    [InlineData(299, true)]
    [InlineData(300, false)]
    public async Task It_lasts_five_minutes(int seconds, bool works)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var nonce = await wallet.NonceAsync();
        _world.Clock.Now += TimeSpan.FromSeconds(seconds);
        await SendAsync(wallet, nonce, works);
    }

    [Fact]
    public async Task Every_changed_byte_is_noticed()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var nonce = Base64Url.Decode(await wallet.NonceAsync());
        for (var i = 0; i < nonce.Length; i++)
        {
            if (i % 15 == 14) wallet = await Wallet.ReadyAsync(_world); // One token allows 20 requests.
            byte[] changed = [.. nonce];
            changed[i] ^= 1;
            await SendAsync(wallet, Base64Url.Encode(changed), false);
        }
        await SendAsync(wallet, Base64Url.Encode(nonce[..55]), false);
        await SendAsync(wallet, Base64Url.Encode([.. nonce, 0]), false);
        await SendAsync(wallet, Base64Url.Encode(nonce) + "=", false);
        await SendAsync(wallet, Base64Url.Encode(nonce), true);
    }

    [Fact]
    public async Task It_works_for_one_successful_request()
    {
        var (first, second) = (await Wallet.ReadyAsync(_world), await Wallet.ReadyAsync(_world));
        var nonce = await first.NonceAsync();
        await SendAsync(first, nonce, true);
        await SendAsync(second, nonce, false);
        await SendAsync(second, await second.NonceAsync(), true);
    }

    [Fact]
    public async Task Many_wallets_sharing_one_nonce_get_one_batch()
    {
        var wallets = new List<Wallet>();
        for (var i = 0; i < 10; i++) wallets.Add(await Wallet.ReadyAsync(_world));
        var nonce = await wallets[0].NonceAsync();
        var replies = await Task.WhenAll(wallets.Select(w => Task.Run(async () => await w.SendCredentialAsync(Wallet.BodyFor([await w.Proof(nonce).SignAsync(Wallet.NewKey())])))));
        Assert.Single(replies, r => r.Status == 200);
        Assert.Equal(9, replies.Count(r => r.Body.Contains("invalid_nonce")));
    }

    [Fact]
    public async Task Keys_rotate_and_old_nonces_work_until_the_old_key_goes()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var (old, second) = (await wallet.NonceAsync(), await wallet.NonceAsync());
        _world.NonceKeys.Insert(0, [.. Enumerable.Repeat((byte)8, 32)]);
        await SendAsync(wallet, old, true);
        await wallet.RefillAsync();
        var made = await wallet.NonceAsync();
        _world.NonceKeys.RemoveAt(1);
        await SendAsync(wallet, second, false);
        await SendAsync(wallet, made, true);
    }

    [Fact]
    public async Task A_nonce_from_another_issuer_with_the_same_key_is_refused()
    {
        var other = new World();
        other.Options = other.Options with { IssuerId = "https://other.example" };
        await SendAsync(await Wallet.ReadyAsync(_world), await new Wallet(other).NonceAsync(), false);
    }

    [Theory]
    [InlineData(31, false)]
    [InlineData(32, true)]
    public async Task A_short_key_is_not_used(int size, bool works)
    {
        _world.NonceKeys[0] = new byte[size];
        var reply = await _world.Issuer.CreateNonceAsync();
        if (works) reply.AssertOk();
        else reply.AssertError("temporarily_unavailable", 503);
    }

    private static async Task SendAsync(Wallet wallet, string nonce, bool works)
    {
        var reply = await wallet.SendCredentialAsync(Wallet.BodyFor([await wallet.Proof(nonce).SignAsync(Wallet.NewKey())]));
        if (works) reply.AssertOk();
        else reply.AssertError("invalid_nonce");
    }
}

public class SigningKeyTests
{
    private readonly World _world = new();

    public static TheoryData<string> Problems => ["ends early", "not started", "site", "missing key", "wrong key", "same start", "ring fails"];

    [Theory, MemberData(nameof(Problems))]
    public async Task Nothing_is_issued_without_a_good_current_certificate(string problem)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var good = _world.Keys;
        var key = Wallet.NewKey();
        switch (problem)
        {
            // Credentials made now last until 11 January.
            case "ends early": _world.Keys = Only(key, await Certificates.CreateIssuerAsync(key, "x", World.Monday, World.Monday.AddDays(21).AddSeconds(-1))); break;
            case "not started": _world.Keys = Only(key, await Certificates.CreateIssuerAsync(key, "x", World.Monday.AddDays(7), World.Monday.AddYears(1))); break;
            case "site": _world.Keys = Only(key, await Certificates.CreateSiteAsync(key, "shop.example", World.Monday, World.Monday.AddYears(1))); break;
            case "missing key": _world.Keys = new KeySet([], [World.Certificate]); break;
            case "wrong key": _world.Keys = Only(key, World.Certificate); break;
            case "same start": _world.Keys = new KeySet(good.Keys, [await Certificates.CreateIssuerAsync(key, "x", World.Monday, World.Monday.AddYears(1))]); break;
            case "ring fails": _world.KeyFailure = new HttpRequestException(); break;
        }
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 503);

        (_world.Keys, _world.KeyFailure) = (good, null);
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Fact]
    public async Task A_certificate_that_ends_exactly_with_the_credentials_is_enough()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var key = Wallet.NewKey();
        _world.Keys = Only(key, await Certificates.CreateIssuerAsync(key, "x", World.Monday, World.Monday.AddDays(21)));
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Fact]
    public async Task Everyone_moves_to_a_new_key_on_its_monday()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var next = Wallet.NewKey();
        var certificate = await Certificates.CreateIssuerAsync(next, "x", World.Monday.AddDays(7), World.Monday.AddYears(1));
        _world.Keys = new KeySet([.. _world.Keys.Keys, new CertifiedKey(next, certificate)], []);
        foreach (var (time, expected) in new[] { (World.Monday.AddDays(7).AddSeconds(-1), World.Certificate), (World.Monday.AddDays(7), certificate) })
        {
            _world.Clock.Now = time;
            (await wallet.RefillAsync()).AssertOk();
            Assert.All(CredentialTests.Read((await wallet.SendCredentialAsync()).AssertOk()), c => Assert.Equal(expected, c.CertificateDer));
        }
    }

    [Fact]
    public async Task If_one_signature_fails_nothing_is_issued_and_everything_can_be_tried_again()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var good = _world.Keys;
        _world.Keys = Only(new FailingKey(World.IssuerKey, failAt: 3), World.Certificate);
        for (var i = 0; i < 15; i++) (await wallet.SendCredentialAsync(await wallet.BodyAsync(5))).AssertError("temporarily_unavailable", 503);
        _world.Keys = good;
        (await wallet.SendCredentialAsync()).AssertOk(); // More failures than batches a day, so failures did not count.
    }

    private static KeySet Only(ISigningKey key, byte[] certificate) => new([new CertifiedKey(key, certificate)], []);

    private sealed class FailingKey(ISigningKey inner, int failAt) : ISigningKey
    {
        private int _calls;
        public byte[] PublicKey => inner.PublicKey;
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) =>
            Interlocked.Increment(ref _calls) % failAt == 0 ? throw new HttpRequestException() : inner.SignAsync(message, ct);
    }
}
