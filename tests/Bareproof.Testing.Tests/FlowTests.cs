using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Testing.Tests.Support;
using Bareproof.Verifier.OpenId;

namespace Bareproof.Testing.Tests;

/// <summary>Issuer, wallet and site together, with nothing changed on the way.</summary>
public class FlowTests
{
    [Theory]
    [InlineData(true, ProofFlow.SameDevice)]
    [InlineData(true, ProofFlow.OtherDevice)]
    [InlineData(false, ProofFlow.SameDevice)]
    [InlineData(false, ProofFlow.OtherDevice)]
    public async Task Over_18_from_issuer_to_wallet_to_site(bool encrypt, ProofFlow flow)
    {
        using var net = new Net(encrypt);
        Assert.Equal(3, await net.CollectAsync());
        for (var left = 2; left >= 0; left--)
        {
            ConsentRequest? shown = null;
            var next = await net.Wallet.PresentAsync(await net.AskAsync(flow: flow), c => { shown = c; return true; });
            Assert.Equal("shop.example", shown!.Host);
            Assert.Equal([new ConsentFact(MdocClaim.AgeOver18, Net.IssuerId)], shown.Facts);
            Assert.Equal(flow == ProofFlow.SameDevice, next is not null);
            var result = await net.CompleteAsync(next);
            Assert.Equal((ProofFailure.None, flow == ProofFlow.SameDevice), (result.Failure, result.RelayProtected));
            Assert.Equal(left, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        }
        Assert.Contains("not enough unused", (await Assert.ThrowsAsync<WalletRefusedException>(async () => await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).Message);
    }

    [Fact]
    public async Task The_site_is_sent_nothing_that_the_last_visit_was()
    {
        using var net = new Net(encrypt: false);
        await net.CollectAsync();
        for (var i = 0; i < 2; i++) await net.Wallet.PresentAsync(await net.AskAsync(), _ => true);
        var responses = net.SentTo("/response/").Select(r => System.Web.HttpUtility.ParseQueryString(r.Body)["vp_token"]!)
            .Select(t => DeviceResponse.Parse(Base64Url.Decode(JsonElement.Parse(t).GetProperty("proof")[0].GetString()!)).IssuerSigned).ToArray();
        Assert.NotEqual(responses[0].DevicePublicKey, responses[1].DevicePublicKey);
        Assert.NotEqual(responses[0].Items[0].Random, responses[1].Items[0].Random);
        Assert.Equal(responses[0].Validity, responses[1].Validity); // The same for everyone this week.
    }

    [Fact]
    public async Task Several_facts_and_a_choice_of_facts()
    {
        using var net = new Net();
        var both = ProofPolicy.AllOf(Net.Over18.Claim, Net.Member.Claim);
        var either = ProofPolicy.AnyOf(both, ProofPolicy.Require(Net.Member.Claim));
        await net.CollectAsync(3, Net.Member);

        var one = await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(either), _ => true), either);
        Assert.Equal([Net.Member.Claim], one.Facts.Select(f => f.Claim)); // It has no age fact, so the second option.

        await net.CollectAsync(3);
        ConsentRequest? shown = null;
        var two = await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(either), c => { shown = c; return true; }), either);
        Assert.Equal([Net.Over18.Claim, Net.Member.Claim], two.Facts.Select(f => f.Claim));
        Assert.Equal(2, shown!.Facts.Count);
        Assert.Equal((2, 1), (net.Wallet.CredentialsLeft(Net.Over18.Claim), net.Wallet.CredentialsLeft(Net.Member.Claim)));
    }

    [Fact]
    public async Task Refills_work_until_the_user_is_stopped()
    {
        using var net = new Net();
        await net.CollectAsync();
        net.Clock.Now += TimeSpan.FromDays(7);
        Assert.Equal(5, await net.Wallet.RefillAsync(MdocClaim.AgeOver18, 5));
        Assert.Equal(8, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        await net.Issuer.StopUserAsync("user");
        Assert.Contains("replied 400 with 'invalid_grant'", (await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.RefillAsync(MdocClaim.AgeOver18))).Message);
        Assert.Contains("no refresh token", (await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.RefillAsync(Net.Member.Claim))).Message);
        Assert.Equal(8, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    [Fact]
    public async Task Credentials_stop_counting_when_they_expire()
    {
        using var net = new Net();
        await net.CollectAsync();
        net.Clock.Now = new(2027, 1, 10, 23, 59, 59, TimeSpan.Zero);
        Assert.Equal(3, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        net.Clock.Now += TimeSpan.FromSeconds(1);
        Assert.Equal(0, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        Assert.Contains("not enough", (await Assert.ThrowsAsync<WalletRefusedException>(async () => await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).Message);
    }

    [Theory]
    [InlineData("0001-01-01")]
    [InlineData("1899-12-30")]
    [InlineData("1900-01-01")]
    [InlineData("1904-01-01")]
    public async Task A_birth_date_that_was_never_entered_gives_nothing_even_to_a_wallet_that_had_some(string date)
    {
        using var net = new Net();
        Assert.Equal(3, await net.CollectAsync());
        net.User = new UserAttributes().Set("birth_date", DateOnly.Parse(date));
        Assert.Null(await net.Issuer.CreateOfferAsync("user", Net.Over18.Id));
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.RefillAsync(MdocClaim.AgeOver18));
        Assert.Equal(3, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    [Fact]
    public async Task Saying_no_uses_up_nothing_and_tells_the_site()
    {
        using var net = new Net();
        await net.CollectAsync();
        var result = await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => false));
        Assert.Equal(ProofFailure.Declined, result.Failure);
        Assert.Equal(3, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        Assert.StartsWith("error=access_denied&state=", Assert.Single(net.SentTo("/response/")).Body);
    }

    [Fact]
    public async Task Every_key_is_used_for_one_thing()
    {
        using var net = new Net();
        await net.CollectAsync();
        await net.CollectAsync();
        string Key(string jwt) => SignedJwt.Parse(jwt, StrictType(jwt), 100_000).Header.GetProperty("jwk").GetProperty("pub").GetString()!;
        static string StrictType(string jwt) => JsonElement.Parse(Base64Url.Decode(jwt.Split('.')[0])).GetProperty("typ").GetString()!;
        var dpop = net.Requests.Where(r => r.Headers.ContainsKey("DPoP")).Select(r => Key(r.Headers["DPoP"])).ToArray();
        Assert.Equal(4, dpop.Length);
        Assert.Equal(2, dpop.Distinct().Count()); // One for each offer.
        var devices = net.SentTo("/credential").SelectMany(r => JsonElement.Parse(r.Body).GetProperty("proofs").GetProperty("jwt").EnumerateArray()).Select(p => Key(p.GetString()!)).ToArray();
        Assert.Equal(6, devices.Distinct().Count());
        Assert.Empty(devices.Intersect(dpop));
    }

    [Fact]
    public async Task The_batch_is_no_larger_than_the_issuer_allows()
    {
        using var net = new Net(issuerOptions: new() { IssuerId = Net.IssuerId, Facts = [Net.Over18], MaxBatchSize = 4, AllowRefills = false });
        Assert.Equal(4, await net.CollectAsync(50));
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.RefillAsync(MdocClaim.AgeOver18));
        foreach (var count in new[] { 0, 101 }) await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => net.CollectAsync(count));
    }

    [Fact]
    public async Task Many_sites_at_once_never_get_the_same_credential()
    {
        using var net = new Net(encrypt: false);
        await net.CollectAsync(5);
        var links = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => net.AskAsync(session: $"s{i}")));
        var results = await Task.WhenAll(links.Select((link, i) => Task.Run(async () =>
        {
            while (true)
            {
                try { return await net.CompleteAsync(await net.Wallet.PresentAsync(link, _ => true), session: $"s{i}"); }
                catch (WalletRefusedException e) when (e.Message.StartsWith("Another request")) { }
                catch (WalletRefusedException) { return null; }
            }
        })));
        Assert.Equal(5, results.Count(r => r?.IsValid == true));
        Assert.Equal(15, results.Count(r => r is null));
        Assert.Equal(5, net.SentTo("/response/").Select(r => r.Body).Distinct().Count());
    }

    [Fact]
    public void A_handler_that_follows_redirects_is_refused()
    {
        using var net = new Net();
        Assert.Throws<ArgumentException>(() => new TestWallet(new HttpClientHandler(), net));
        Assert.Throws<ArgumentException>(() => new TestWallet(new SocketsHttpHandler(), net));
        Assert.Throws<ArgumentNullException>(() => new TestWallet(null!, net));
        Assert.Throws<ArgumentNullException>(() => new TestWallet(net, null!));
        _ = new TestWallet(new SocketsHttpHandler { AllowAutoRedirect = false }, net);
    }

    [Fact]
    public void Only_the_contracts_types_are_public() =>
        Assert.Equal(["ConsentFact", "ConsentRequest", "TestWallet", "WalletRefusedException"], typeof(TestWallet).Assembly.GetExportedTypes().Select(t => t.Name).Order());
}
