using System.Net;

namespace Website.Tests;

/// <summary>How to test your own site from start to finish, with a pretend wallet instead of a phone.</summary>
public class WineShopTests
{
    [Fact]
    public async Task An_adult_gets_in()
    {
        await using var world = await World.StartAsync();
        var (link, code) = await world.OfferAsync("alice");
        Assert.Equal(1, await world.Wallet.CollectAsync(link!, code, count: 1));
        using var browser = world.Browser("https://shop.example");

        // The visitor presses the button, which opens their wallet.
        using var start = await browser.PostAsync("/age-check", null);
        var next = await world.Wallet.PresentAsync(start.Headers.Location!.OriginalString, ask =>
        {
            Assert.Equal("shop.example", ask.Host);
            Assert.Equal("age_over_18", ask.Facts.Single().Claim.Element);
            return true; // The visitor agrees.
        });

        // A real browser does this step by itself.
        using var finish = await browser.PostAsync("/age-check/finish", World.Code(next));
        Assert.Equal("/wine", finish.Headers.Location?.OriginalString);
        Assert.Contains("Welcome", await browser.GetStringAsync("/wine"));
    }

    [Fact]
    public async Task A_loyal_customer_gets_the_discount()
    {
        await using var world = await World.StartAsync();
        var (link, code) = await world.OfferAsync("alice", "loyal_customer_v1");
        await world.Wallet.CollectAsync(link!, code, count: 1);
        using var browser = world.Browser("https://shop.example");

        using var start = await browser.PostAsync("/discount", null);
        var next = await world.Wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true);
        using var finish = await browser.PostAsync("/discount/finish", World.Code(next));

        Assert.Contains("EXAMPLE10", await finish.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_new_customer_is_not_offered_the_discount()
    {
        await using var world = await World.StartAsync();
        Assert.Null((await world.OfferAsync("ben", "loyal_customer_v1")).Link);
    }

    [Fact]
    public async Task Someone_who_says_no_stays_out()
    {
        await using var world = await World.StartAsync();
        var (link, code) = await world.OfferAsync("alice");
        await world.Wallet.CollectAsync(link!, code, count: 1);
        using var browser = world.Browser("https://shop.example");

        using var start = await browser.PostAsync("/age-check", null);
        var next = await world.Wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => false);
        using var finish = await browser.PostAsync("/age-check/finish", World.Code(next));

        Assert.Equal("/sorry", finish.Headers.Location?.OriginalString);
        using var wine = await browser.GetAsync("/wine");
        Assert.Equal(HttpStatusCode.Redirect, wine.StatusCode);
    }

    [Theory]
    [InlineData("ben")] // 15 years old.
    [InlineData("carol")] // Closed their account.
    [InlineData("nobody")]
    public async Task The_bank_offers_nothing_if_it_cannot_say_yes(string user)
    {
        await using var world = await World.StartAsync();
        Assert.Null((await world.OfferAsync(user)).Link);
    }

    [Fact]
    public async Task The_bank_offers_nothing_without_signing_in()
    {
        await using var world = await World.StartAsync();
        using var browser = world.Browser("https://id.example");
        using var reply = await browser.PostAsync("/offer/age_over_18", null);
        Assert.Equal(HttpStatusCode.Redirect, reply.StatusCode);
    }

    [Theory]
    [InlineData("https://id.example")]
    [InlineData("https://shop.example")]
    public async Task Both_apps_are_healthy(string address)
    {
        await using var world = await World.StartAsync();
        using var browser = world.Browser(address);
        Assert.Equal("Healthy", await browser.GetStringAsync("/health"));
    }

    [Theory]
    [InlineData("https://id.example", "/.well-known/openid-credential-issuer")]
    [InlineData("https://shop.example", "/bareproof/request/x")]
    public async Task Each_network_has_one_limit(string address, string path)
    {
        // The app takes the visitor's address from a header, as it would behind a proxy.
        await using var world = await World.StartAsync("--ForwardedHeaders_Enabled", "true");
        using var browser = world.Browser(address);
        async Task<bool> IsRefusedAsync(string visitor)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path) { Headers = { { "X-Forwarded-For", visitor } } };
            using var reply = await browser.SendAsync(request);
            return reply.StatusCode == HttpStatusCode.TooManyRequests;
        }

        for (var i = 1; i <= 60; i++)
        {
            Assert.False(await IsRefusedAsync($"2001:db8:1:1::{i:x}"));
            Assert.False(await IsRefusedAsync(i % 2 == 0 ? "192.0.2.1" : "::ffff:192.0.2.1")); // Two ways to write one address.
        }
        Assert.True(await IsRefusedAsync("2001:db8:1:1:ffff::1"));
        Assert.True(await IsRefusedAsync("192.0.2.1"));
        Assert.False(await IsRefusedAsync("2001:db8:1:2::1"));
        Assert.False(await IsRefusedAsync("192.0.2.2"));
    }

    [Fact]
    public void The_pretend_sign_in_and_throwaway_keys_are_only_for_development()
    {
        string[] args = ["--environment", "Production", "--Address", "https://id.example", "--ConnectionStrings:Redis", "localhost:1,abortConnect=false,connectTimeout=100"];
        Assert.Contains("Bareproof:Issuer:Key", Assert.ThrowsAny<InvalidOperationException>(() => Bank.Build(args)).Message);
        Assert.Contains("Bareproof:Site", Assert.ThrowsAny<InvalidOperationException>(() => WineShop.Build(args)).Message);
    }
}
