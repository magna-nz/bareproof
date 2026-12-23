using System.Text;
using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;
using Bareproof.Issuer.OpenId;
using Bareproof.Issuer.Tests.Support;

namespace Bareproof.Issuer.Tests;

/// <summary>Limits, outages, races and leaks.</summary>
public class SafetyTests
{
    private readonly World _world = new();

    [Fact]
    public async Task A_user_gets_ten_batches_of_a_fact_a_day()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        for (var i = 0; i < 10; i++)
        {
            (await wallet.SendCredentialAsync()).AssertOk();
            (await wallet.RefillAsync()).AssertOk();
        }
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 429);
        Assert.False(_world.LastRefusal.IsFault); // The user's doing, not the issuer's.

        var newDevice = await Wallet.ReadyAsync(_world);
        (await newDevice.SendCredentialAsync()).AssertError("temporarily_unavailable", 429);
        var otherFact = await Wallet.ReadyAsync(_world, World.Member);
        (await otherFact.SendCredentialAsync(await otherFact.BodyAsync(fact: World.Member))).AssertOk();

        _world.Clock.Now = World.Monday.AddDays(2).AddSeconds(-1); // The last second of the same day.
        (await wallet.RefillAsync()).AssertOk();
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 429);
        _world.Clock.Now += TimeSpan.FromSeconds(1);
        (await wallet.SendCredentialAsync()).AssertOk(); // The token survived too.
    }

    [Fact]
    public async Task The_daily_limit_holds_for_many_devices_at_once()
    {
        _world.Options = _world.Options with { MaxBatchesPerDay = 3 };
        var wallets = new List<Wallet>();
        for (var i = 0; i < 12; i++) wallets.Add(await Wallet.ReadyAsync(_world));
        var replies = await Task.WhenAll(wallets.Select(w => Task.Run(() => { w.Issuer = _world.NewIssuer(); return w.SendCredentialAsync(); })));
        Assert.Equal((3, 9), (replies.Count(r => r.Status == 200), replies.Count(r => r.Status == 429)));
    }

    [Fact]
    public async Task Refused_requests_do_not_use_up_the_daily_limit()
    {
        _world.Options = _world.Options with { MaxBatchesPerDay = 1 };
        var wallet = await Wallet.ReadyAsync(_world);
        var nonce = await wallet.NonceAsync();
        var proof = await wallet.Proof(nonce).SignAsync(Wallet.NewKey());
        (await wallet.SendCredentialAsync(Wallet.BodyFor([proof, proof]))).AssertError("invalid_proof");

        // The fourth call marks the nonce, just after the batch was counted.
        _world.Store.Reset();
        _world.Store.Before = call => call == 4 ? UseNonceAsync(nonce) : Task.CompletedTask;
        (await wallet.SendCredentialAsync(Wallet.BodyFor([proof]))).AssertError("invalid_nonce");
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    /// <summary>Uses the nonce for another user's batch.</summary>
    private async Task UseNonceAsync(string nonce)
    {
        _world.Store.Before = null;
        _world.Users["other"] = World.Adult();
        var wallet = new Wallet(_world);
        (await wallet.RedeemAsync((await _world.Issuer.CreateOfferAsync("other", "age_over_18"))!)).AssertOk();
        (await wallet.SendCredentialAsync(Wallet.BodyFor([await wallet.Proof(nonce).SignAsync(Wallet.NewKey())]))).AssertOk();
    }

    public static TheoryData<string> Flows => ["code", "refill", "credential"];

    private async Task<(Wallet Wallet, Func<Task<ProtocolReply>> Run)> PrepareAsync(string flow)
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var offer = await wallet.OfferAsync();
        return (wallet, flow switch
        {
            "code" => () => wallet.RedeemAsync(offer),
            "refill" => () => wallet.RefillAsync(),
            _ => () => wallet.SendCredentialAsync(),
        });
    }

    /// <summary>Fails each store call in turn, before it runs. Nothing is given out, and a second try works.</summary>
    [Theory, MemberData(nameof(Flows))]
    public async Task Every_store_failure_is_a_503_and_can_be_tried_again(string flow)
    {
        var (_, count) = await CountCallsAsync(flow);
        for (var failing = 1; failing <= count; failing++)
        {
            foreach (var failure in new Exception[] { new StoreFullException(), new TimeoutException(), new OperationCanceledException() })
            {
                var (_, run) = await PrepareAsync(flow);
                _world.Store.Reset();
                _world.Store.Before = call => call == failing ? throw failure : Task.CompletedTask;
                (await run()).AssertError("temporarily_unavailable", 503);
                Assert.DoesNotContain("example", _world.LastRefusal.Detail);
                _world.Store.Reset();
                (await run()).AssertOk();
                _world.Clock.Now += TimeSpan.FromDays(1);
            }
        }
    }

    /// <summary>Stops the user before each store call in turn, and while the user is being read. Whatever was handed out must be useless.</summary>
    [Theory, MemberData(nameof(Flows))]
    public async Task Stopping_a_user_beats_a_request_that_is_half_done(string flow)
    {
        var (_, count) = await CountCallsAsync(flow);
        for (var at = 0; at <= count; at++)
        {
            var (wallet, run) = await PrepareAsync(flow);
            var (accessBefore, refreshBefore) = (wallet.AccessToken, wallet.RefreshToken);
            _world.Store.Reset();
            async Task Stop()
            {
                _world.Store.Before = null;
                _world.OnAttributes = null;
                await _world.NewIssuer().StopUserAsync(World.User);
            }
            if (at == 0) _world.OnAttributes = Stop;
            else _world.Store.Before = call => call == at ? Stop() : Task.CompletedTask;

            var reply = await run();
            Assert.False(flow == "credential" && reply.Status == 200, $"Stopped at {at}, but credentials were issued.");
            foreach (var access in new[] { wallet.AccessToken, accessBefore }.Distinct())
            {
                wallet.AccessToken = access;
                (await wallet.SendCredentialAsync()).AssertError("invalid_token", 401);
            }
            foreach (var refresh in new[] { wallet.RefreshToken, refreshBefore }.Distinct()) (await wallet.RefillAsync(refresh)).AssertError("invalid_grant");
            _world.Clock.Now += TimeSpan.FromDays(1);
        }
    }

    private async Task<(Wallet, int)> CountCallsAsync(string flow)
    {
        var (wallet, run) = await PrepareAsync(flow);
        _world.Store.Reset();
        (await run()).AssertOk();
        Assert.InRange(_world.Store.Calls, 4, 12);
        return (wallet, _world.Store.Calls);
    }

    [Fact]
    public async Task Other_outages_are_a_503_without_their_message()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        _world.AttributeFailure = new InvalidOperationException("born 1990-05-17");
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
        Assert.Equal("Something the issuer depends on failed with InvalidOperationException.", _world.LastRefusal.Detail);
        _world.AttributeFailure = null;
        var body = await wallet.BodyAsync();
        _world.SecretFailure = new Core.Keys.SecretUnavailableException("down");
        (await _world.Issuer.CreateNonceAsync()).AssertError("temporarily_unavailable", 503);
        (await wallet.SendCredentialAsync(body)).AssertError("temporarily_unavailable", 503);
        _world.SecretFailure = null;
        (await wallet.SendCredentialAsync(body)).AssertOk();
    }

    [Fact]
    public async Task A_cancelled_request_is_cancelled_and_not_reported_as_an_outage()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var body = Encoding.UTF8.GetBytes((await wallet.BodyAsync()).ToJsonString());
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await _world.Issuer.CredentialAsync("application/json", body,
            [$"DPoP {wallet.AccessToken}"], [await wallet.CredentialDpop().SignAsync(wallet.DpopKey)], cancel.Token));
        Assert.Empty(_world.Refusals);
    }

    /// <summary>The wallet hangs up three times, at each store call in turn, and one later each time because an attempt may still be taken. That may cost it a token, but never one of the user's few attempts or batches.</summary>
    [Theory]
    [InlineData("code", WhenCancelled.Stop_before_the_work)]
    [InlineData("code", WhenCancelled.Do_the_work_and_lose_the_reply)]
    [InlineData("credential", WhenCancelled.Stop_before_the_work)]
    [InlineData("credential", WhenCancelled.Do_the_work_and_lose_the_reply)]
    public async Task Hanging_up_never_counts_against_the_user(string flow, WhenCancelled when)
    {
        _world.Options = _world.Options with { MaxBatchesPerDay = 1 };
        var (_, count) = await CountCallsAsync(flow);
        for (var at = 1; at <= count; at++)
        {
            _world.Clock.Now += TimeSpan.FromDays(1);
            var wallet = flow == "code" ? new Wallet(_world) : await Wallet.ReadyAsync(_world);
            var offer = await wallet.OfferAsync();
            var body = Encoding.UTF8.GetBytes((await wallet.BodyAsync()).ToJsonString());
            for (var i = 0; i < 3; i++)
            {
                using var caller = new CancellationTokenSource();
                _world.Store.Reset();
                _world.Store.WhenCancelled = when;
                _world.Store.Before = call => call == at + i ? caller.CancelAsync() : Task.CompletedTask;
                try
                {
                    if (flow == "code") await _world.Issuer.TokenAsync(Wallet.FormType, Wallet.Encode(Wallet.CodeForm(offer)), [await wallet.TokenDpop().SignAsync(wallet.DpopKey)], caller.Token);
                    else await _world.Issuer.CredentialAsync("application/json", body, [$"DPoP {wallet.AccessToken}"], [await wallet.CredentialDpop().SignAsync(wallet.DpopKey)], caller.Token);
                }
                catch (OperationCanceledException) { }
            }
            _world.Store.Reset();
            if (flow == "code")
            {
                await wallet.RedeemAsync(offer); // The offer itself may be gone by now.
                Assert.DoesNotContain(_world.Refusals, r => r.Detail.Contains("too many"));
            }
            else if (!_world.Refusals.Any(r => r.Detail.StartsWith("The token was used", StringComparison.Ordinal)))
            {
                (await (await Wallet.ReadyAsync(_world)).SendCredentialAsync()).AssertOk();
            }
        }
    }

    [Fact]
    public async Task A_store_with_a_faster_clock_does_not_let_a_proof_or_nonce_be_used_twice()
    {
        _world.StoreIsAhead = TimeSpan.FromSeconds(30);
        var wallet = await Wallet.ReadyAsync(_world);
        var (token, dpop, nonce) = (new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = wallet.RefreshToken! }, wallet.TokenDpop(), await wallet.NonceAsync());
        _world.Clock.Now += TimeSpan.FromSeconds(290);
        (await wallet.SendTokenAsync(token, dpop)).AssertOk();
        (await wallet.SendTokenAsync(token, dpop)).AssertError("invalid_dpop_proof");

        for (var i = 0; i < 2; i++)
        {
            wallet = await Wallet.ReadyAsync(_world);
            var reply = await wallet.SendCredentialAsync(Wallet.BodyFor([await wallet.Proof(nonce).SignAsync(Wallet.NewKey())]));
            if (i == 0) reply.AssertOk();
            else reply.AssertError("invalid_nonce");
        }
    }

    [Fact]
    public async Task One_link_or_token_cannot_fill_the_store()
    {
        var wallet = new Wallet(_world);
        var offer = await wallet.OfferAsync();
        var wrong = Wallet.CodeForm(offer);
        wrong["tx_code"] = "no";
        for (var i = 0; i < 30; i++) Assert.Equal(400, (await wallet.SendTokenAsync(wrong)).Status);
        Assert.Equal(0, _world.Store.Marks); // Someone who does not know the code cannot store anything.

        wallet = await Wallet.ReadyAsync(_world);
        foreach (var send in new Func<Task<ProtocolReply>>[] { () => wallet.RefillAsync(), () => wallet.SendCredentialAsync([]) })
        {
            var before = _world.Store.Marks;
            for (var i = 0; i < 20; i++) Assert.NotEqual(429, (await send()).Status);
            for (var i = 0; i < 5; i++) (await send()).AssertError("temporarily_unavailable", 429);
            Assert.Equal(before + 20, _world.Store.Marks);
        }
        _world.Clock.Now += TimeSpan.FromMinutes(11);
        (await wallet.RefillAsync()).AssertOk();
    }

    /// <summary>The count must last as long as the marks do, or more could be stored before the first ones end.</summary>
    [Fact]
    public async Task The_limit_lasts_as_long_as_the_marks()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        for (var i = 0; i < 20; i++) (await wallet.RefillAsync()).AssertOk();
        _world.Clock.Now += TimeSpan.FromSeconds(599);
        (await wallet.RefillAsync()).AssertError("temporarily_unavailable", 429);
        _world.Clock.Now += TimeSpan.FromSeconds(2);
        (await wallet.RefillAsync()).AssertOk();
    }

    [Fact]
    public async Task Sending_a_captured_request_again_does_not_lock_out_its_owner()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var refill = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = wallet.RefreshToken! };
        var captured = wallet.TokenDpop();
        (await wallet.SendTokenAsync(refill, captured)).AssertOk();
        for (var i = 0; i < 50; i++) (await wallet.SendTokenAsync(refill, captured)).AssertError("invalid_dpop_proof");
        (await wallet.RefillAsync()).AssertOk();

        var used = wallet.CredentialDpop();
        (await wallet.SendCredentialAsync([], used)).AssertError("invalid_credential_request");
        for (var i = 0; i < 50; i++) (await wallet.SendCredentialAsync([], used)).AssertError("invalid_dpop_proof", 401);
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Fact]
    public async Task The_health_check_fails_when_nothing_can_be_issued()
    {
        await _world.Issuer.CheckReadyAsync();
        async Task FailsAsync() => await Assert.ThrowsAnyAsync<Exception>(() => _world.Issuer.CheckReadyAsync());

        var site = await Certificates.CreateSiteAsync(World.IssuerKey, "shop.example", World.Monday, World.Monday.AddYears(1));
        var good = _world.Keys;
        _world.Keys = new([new CertifiedKey(World.IssuerKey, site)], []);
        await FailsAsync();
        _world.Keys = good;
        _world.Clock.Now = World.Monday.AddYears(1).AddDays(-8); // Still valid, but new credentials would outlive it.
        await FailsAsync();
        _world.Clock.Now = World.Monday.AddYears(1).AddDays(8);
        await FailsAsync();
    }

    [Fact]
    public async Task The_health_check_fails_when_the_key_cannot_sign_and_says_why()
    {
        _world.Keys = new([new CertifiedKey(new RefusingKey(), World.Certificate)], []);
        Assert.Equal("The key is off.", (await Assert.ThrowsAsync<SigningKeyException>(() => _world.Issuer.CheckReadyAsync())).Message);
        _world.Keys = new([], [World.Certificate]);
        Assert.Contains("missing or disabled", (await Assert.ThrowsAsync<SigningKeyException>(() => _world.Issuer.CheckReadyAsync())).Message);
    }

    [Fact]
    public async Task The_app_is_told_which_failures_are_its_own()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var good = _world.Keys;
        _world.Keys = new([new CertifiedKey(new RefusingKey(), World.Certificate)], []);
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
        Assert.Equal(new IssuerRefusal("temporarily_unavailable", "The key is off.") { IsFault = true }, _world.LastRefusal);

        _world.Keys = good;
        _world.KeyFailure = new HttpRequestException("private detail");
        (await wallet.SendCredentialAsync()).AssertError("temporarily_unavailable", 503);
        Assert.Equal("Something the issuer depends on failed with HttpRequestException.", _world.LastRefusal.Detail);
        Assert.True(_world.LastRefusal.IsFault);

        (await _world.Issuer.TokenAsync(null, default, [])).AssertError("invalid_request");
        Assert.False(_world.LastRefusal.IsFault);
    }

    private sealed class RefusingKey : ISigningKey
    {
        public byte[] PublicKey => World.IssuerKey.PublicKey;
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => throw new SigningKeyException("The key is off.");
    }

    [Fact]
    public async Task A_failing_log_does_not_change_the_reply()
    {
        var issuer = new OpenIdIssuer(_world.Options, _world, _world, _world, _world.Store, _world.Clock, _ => throw new IOException());
        (await issuer.TokenAsync(null, default, [])).AssertError("invalid_request");
        var quiet = new OpenIdIssuer(_world.Options, _world, _world, _world, _world.Store, _world.Clock);
        (await quiet.TokenAsync(null, default, [])).AssertError("invalid_request");
    }

    [Fact]
    public async Task Secrets_attributes_and_keys_never_reach_the_store_or_the_log()
    {
        var wallet = new Wallet(_world);
        var offer = await wallet.OfferAsync();
        var form = Wallet.CodeForm(offer);
        (await wallet.SendTokenAsync(new(form) { ["tx_code"] = offer.TransactionCode == "00000000" ? "1" : "00000000" })).AssertError("invalid_grant");
        await wallet.RedeemAsync(offer);
        var body = await wallet.BodyAsync();
        var nonce = JsonElement.Parse(Encoding.UTF8.GetString(Base64Url.Decode(body["proofs"]!["jwt"]![0]!.GetValue<string>().Split('.')[1]))).GetProperty("nonce").GetString()!;
        (await wallet.SendCredentialAsync(body, authorization: "DPoP wrong")).AssertError("invalid_dpop_proof", 401);
        var credentials = (await wallet.SendCredentialAsync(body)).AssertOk();
        await wallet.RefillAsync();
        var devices = CredentialTests.Read(credentials).Select(c => c.DevicePublicKey).ToArray();

        var secrets = new[] { form["pre-authorized_code"], offer.TransactionCode!, wallet.AccessToken!, wallet.RefreshToken!, nonce, "1990", "05/17" };
        var log = string.Join("\n", _world.Refusals.Select(r => r.ToString()));
        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, _world.Store.AllText);
            Assert.DoesNotContain(secret, log);
        }
        foreach (var device in devices)
        {
            var hash = System.Security.Cryptography.SHA256.HashData(device);
            foreach (var trace in new[] { device, hash, Jwk.Thumbprint(device) })
            {
                Assert.DoesNotContain(_world.Store.Written, w => w.AsSpan().IndexOf(trace) >= 0);
                Assert.DoesNotContain(Convert.ToHexString(trace), _world.Store.AllText);
                Assert.DoesNotContain(Base64Url.Encode(trace), _world.Store.AllText);
            }
        }
    }

    [Fact]
    public async Task Someone_who_reads_the_store_cannot_try_out_transaction_codes()
    {
        var offer = await new Wallet(_world).OfferAsync();
        var stored = _world.Store.AllText;
        Assert.Contains("\"code\":\"", stored);
        // How the issuer would hash the code if it left the offer's secret out.
        byte[] guess = [.. new[] { "bareproof-issuer", World.IssuerId, "tx_code", offer.TransactionCode! }
            .SelectMany(part => (byte[])[0, 0, 0, (byte)part.Length, .. Encoding.UTF8.GetBytes(part)])];
        Assert.DoesNotContain(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(guess)), stored);
    }

    [Fact]
    public async Task Two_issuers_can_share_a_store()
    {
        var wallet = await Wallet.ReadyAsync(_world);
        var offer = await wallet.OfferAsync(withCode: false);
        var other = new OpenIdIssuer(_world.Options with { IssuerId = "https://other.example" }, _world, _world, _world, _world.Store, _world.Clock);
        var dpop = await wallet.TokenDpop().With("htu", "https://other.example/token").SignAsync(wallet.DpopKey);
        (await other.TokenAsync(Wallet.FormType, Wallet.Encode(Wallet.CodeForm(offer)), [dpop])).AssertError("invalid_grant");
        await other.StopUserAsync(World.User);
        (await wallet.SendCredentialAsync()).AssertOk();
    }

    [Fact]
    public async Task Random_input_never_throws()
    {
        var random = new Random(7);
        var wallet = await Wallet.ReadyAsync(_world);
        for (var i = 0; i < 500; i++)
        {
            if (i % 100 == 99) wallet = await Wallet.ReadyAsync(_world); // One token allows 20 requests.
            var body = new byte[random.Next(200)];
            random.NextBytes(body);
            var text = Encoding.Latin1.GetString(body);
            Assert.NotEqual(200, (await _world.Issuer.TokenAsync(i % 3 == 0 ? text : Wallet.FormType, body, [text])).Status);
            Assert.NotEqual(200, (await _world.Issuer.CredentialAsync("application/json", body, [$"DPoP {(i % 2 == 0 ? wallet.AccessToken : text)}"],
                [i % 5 == 0 ? await wallet.CredentialDpop().SignAsync(wallet.DpopKey) : text])).Status);
        }
        Assert.DoesNotContain(_world.Refusals, r => r.Error == "temporarily_unavailable");
    }
}

public class ApiTests
{
    [Fact]
    public void Only_the_contracts_types_are_public() =>
        Assert.Equal(["CredentialOffer", "IAttributeSource", "IssuerRefusal", "OpenIdIssuer", "OpenIdIssuerOptions"],
            typeof(OpenIdIssuer).Assembly.GetExportedTypes().Where(t => t.Namespace == "Bareproof.Issuer.OpenId").Select(t => t.Name).Order());
}
