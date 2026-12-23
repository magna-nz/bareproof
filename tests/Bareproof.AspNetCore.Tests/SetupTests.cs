using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Bareproof.AspNetCore.Tests.Support;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Verifier.AspNetCore;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Bareproof.AspNetCore.Tests;

/// <summary>The short way to set up an issuer and a site.</summary>
public class SetupTests
{
    private static readonly NewKey Bank = NewKey.ForIssuerAsync("Bank").Result, Other = NewKey.ForIssuerAsync("Other").Result, Shop = NewKey.ForSiteAsync("shop.example").Result;
    private static readonly MdocClaim Member = new("example.member.1", "example.member.1", "member");

    private static string TextOf(NewKey key, string id = "https://id.example") => new IssuerDescription(id, 2, [Convert.FromBase64String(key.Certificate)]).ToText();

    private static Dictionary<string, string?> Good() => new()
    {
        ["Bareproof:Issuer:Key"] = Bank.Key, ["Bareproof:Issuer:Certificate"] = Bank.Certificate, ["Bareproof:Issuer:NonceKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        ["Bareproof:Site:Key"] = Shop.Key, ["Bareproof:Site:Certificate"] = Shop.Certificate, ["Bareproof:Site:Issuers:Bank"] = TextOf(Bank),
    };

    private static IResult Show(HttpContext http, ProofResult result) => Results.Text(result.IsValid ? "Welcome" : $"No: {result.Failure}");

    private static async Task<LiveApp> StartAsync(Dictionary<string, string?>? settings, string environment = "Production", bool isDevelopment = false, MdocClaim? trustedFor = null,
        Action<WebApplication>? use = null, Action<WebApplicationBuilder>? change = null, Action<IssuerSetup>? issuer = null, Action<SiteSetup>? site = null)
    {
        var (builder, logs) = LiveApp.CreateBuilder(environment);
        builder.Configuration.AddInMemoryCollection(settings ?? []);
        if (!isDevelopment) builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddBareproofIssuer<Users>("https://id.example", setup =>
        {
            setup.Facts.Add(Fact.AgeAtLeast(18));
            if (isDevelopment) setup.UseDevelopmentDefaults();
            issuer?.Invoke(setup);
        });
        builder.Services.AddBareproofVerifier("https://shop.example", setup =>
        {
            setup.Trust("Bank", trustedFor ?? MdocClaim.AgeOver18);
            if (isDevelopment) setup.UseDevelopmentDefaults();
            site?.Invoke(setup);
        });
        change?.Invoke(builder);
        var app = builder.Build();
        use?.Invoke(app);
        app.MapBareproofIssuer();
        app.MapBareproofVerifier();
        app.MapBareproofCheck("/age-check", MdocClaim.AgeOver18, Show);
        return await LiveApp.ServeAsync(app, logs, new Live(app));
    }

    /// <summary>The wallet trusts the issuer, whatever the site does.</summary>
    private sealed class Live(WebApplication app) : ITrustSource
    {
        public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) =>
            new([new TrustedIssuer(await app.Services.GetRequiredService<OpenIdIssuer>().GetDescriptionAsync(ct), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);
    }

    private static FormUrlEncodedContent Code(string code) => new([new("code", code)]);

    /// <summary>What a browser does, script included. Gives the final page and the code.</summary>
    private static async Task<(string Page, string Code)> VisitAsync(LiveApp app, HttpClient browser, string path = "/age-check")
    {
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync(path, null);
        Assert.Equal(HttpStatusCode.SeeOther, start.StatusCode);
        var back = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=");
        Assert.Equal("https://shop.example/bareproof/return", back[0]);
        var page = await browser.GetStringAsync(back[0]);
        using var finish = await browser.PostAsync(WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*)\"").Groups[1].Value), Code(back[1]));
        return (await finish.Content.ReadAsStringAsync(), back[1]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // With no settings at all.
    public async Task Over_18_with_the_short_setup(bool isDevelopment)
    {
        await using var app = await StartAsync(isDevelopment ? null : Good(), isDevelopment ? "Development" : "Production", isDevelopment);
        using var browser = app.Browser();
        var (page, code) = await VisitAsync(app, browser);
        Assert.Equal("Welcome", page);
        Assert.Equal("No: NotAnswered", await (await browser.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync()); // Only once.
        Assert.Equal(isDevelopment ? 2 : 0, app.Logs.From(LogLevel.Warning).Count(l => l.Contains("throwaway key")));
        foreach (var secret in new[] { Bank.Key, Shop.Key, code }) Assert.DoesNotContain(secret, app.Logs.All);
    }

    [Fact]
    public async Task Another_browser_cannot_finish_it()
    {
        await using var app = await StartAsync(Good());
        using HttpClient browser = app.Browser(), stranger = app.Browser();
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync("/age-check", null);
        var code = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=")[1];
        using var own = await stranger.PostAsync("/age-check", null); // It has a session of its own.
        foreach (var (client, expected) in new[] { (stranger, "No: NotAnswered"), (browser, "Welcome") })
            Assert.Equal(expected, await (await client.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task An_issuer_is_trusted_only_for_the_facts_named_and_only_while_its_text_is_there()
    {
        await using (var app = await StartAsync(Good(), trustedFor: Member))
        {
            using var browser = app.Browser();
            Assert.Equal("No: UntrustedIssuer", (await VisitAsync(app, browser)).Page);
        }
        await using (var app = await StartAsync(Good()))
        {
            using var browser = app.Browser();
            foreach (var (text, expected) in new[] { (TextOf(Other), "No: UntrustedIssuer"), ("damaged", "No: TrustUnavailable"), ("", "No: TrustUnavailable"), (TextOf(Bank), "Welcome") })
            {
                app.App.Configuration["Bareproof:Site:Issuers:Bank"] = text; // As when the configuration reloads.
                Assert.Equal(expected, (await VisitAsync(app, browser)).Page);
            }
        }
    }

    [Theory]
    [InlineData("Issuer:Key", null, "Issuer:Key is not set")]
    [InlineData("Issuer:Certificate", " ", "Issuer:Certificate is not set")]
    [InlineData("Issuer:NonceKey", null, "Issuer:NonceKey is not set")]
    [InlineData("Issuer:NonceKey", "AAAA", "Issuer:NonceKey is too short")]
    [InlineData("Issuer:NonceKey", "?secret?", "Issuer:NonceKey cannot be used")]
    [InlineData("Issuer:Key", "?secret?", "Issuer:Key and Bareproof:Issuer:Certificate cannot be used")]
    [InlineData("Issuer:Key", "other", "missing or disabled")]
    [InlineData("Issuer:Certificate", "?secret?", "not base64")]
    [InlineData("Issuer:Certificate", "AAAA", "Not a valid certificate")]
    [InlineData("Site:Key", null, "Site:Key is not set")]
    [InlineData("Site:Certificate", null, "Site:Certificate is not set")]
    [InlineData("Site:Issuers:Bank", null, "Site:Issuers:Bank is not set")]
    [InlineData("Site:Issuers:Bank", "?secret?", "Site:Issuers:Bank cannot be used")]
    public async Task A_missing_or_wrong_setting_stops_the_app_and_is_named(string name, string? value, string expected)
    {
        var settings = Good();
        settings[$"Bareproof:{name}"] = value == "other" ? Other.Key : value;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings));
        Assert.Contains(expected, error.Message);
        foreach (var secret in new[] { "?secret?", Bank.Key, Shop.Key, Other.Key }) Assert.DoesNotContain(secret, error.ToString());
    }

    [Fact]
    public async Task Certificates_of_the_wrong_kind_or_host_stop_the_app()
    {
        var elsewhere = await NewKey.ForSiteAsync("elsewhere.example");
        foreach (var (side, key, expected) in new[] { ("Issuer", Shop, "cannot be used by an issuer"), ("Site", Bank, "for an issuer, not shop.example"), ("Site", elsewhere, "for elsewhere.example, not shop.example") })
        {
            var settings = Good();
            (settings[$"Bareproof:{side}:Key"], settings[$"Bareproof:{side}:Certificate"]) = (key.Key, key.Certificate);
            Assert.Contains(expected, (await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings))).Message);
        }
    }

    /// <summary>Even if every setting is there, because the next change could remove one.</summary>
    [Theory]
    [InlineData("Production", true)]
    [InlineData("Staging", false)]
    public async Task Development_defaults_stop_the_app_anywhere_else(string environment, bool isIssuer)
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(Good(), environment,
            issuer: s => { if (isIssuer) s.UseDevelopmentDefaults(); }, site: s => { if (!isIssuer) s.UseDevelopmentDefaults(); }));
        Assert.Contains("only when the environment is Development", error.Message);
    }

    /// <summary>In development, half a key is a mistake, and an issuer elsewhere still needs its text.</summary>
    [Fact]
    public async Task Development_defaults_do_not_hide_mistakes()
    {
        Assert.Contains("Site:Certificate is not set", (await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartAsync(new() { ["Bareproof:Site:Key"] = Shop.Key }, "Development", isDevelopment: true))).Message);
        Assert.Contains("Site:Key is not set", (await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartAsync(new() { ["Bareproof:Site:Certificate"] = Shop.Certificate }, "Development", isDevelopment: true))).Message);

        var (builder, _) = LiveApp.CreateBuilder("Development");
        builder.Services.AddBareproofVerifier("https://shop.example", s => { s.Trust("Bank", MdocClaim.AgeOver18); s.UseDevelopmentDefaults(); });
        Assert.Contains("Issuers:Bank is not set", Assert.Throws<InvalidOperationException>(() => builder.Build().MapBareproofVerifier()).Message);
    }

    [Fact]
    public async Task Without_development_defaults_an_issuer_in_the_same_app_still_needs_its_text()
    {
        var settings = Good();
        settings.Remove("Bareproof:Site:Issuers:Bank");
        await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(settings, "Development"));
    }

    [Fact]
    public void Missing_storage_or_trust_is_explained()
    {
        var (builder, _) = LiveApp.CreateBuilder("Production");
        builder.Configuration.AddInMemoryCollection(Good());
        builder.Services.AddBareproofIssuer<Users>("https://id.example", s => s.Facts.Add(Fact.AgeAtLeast(18)));
        builder.Services.AddBareproofVerifier("https://shop.example", _ => { });
        var app = builder.Build();
        Assert.Contains("RedisTransactionStore", Assert.Throws<InvalidOperationException>(() => app.MapBareproofIssuer()).Message);
        Assert.Contains("No issuer is trusted", Assert.Throws<InvalidOperationException>(() => app.MapBareproofVerifier()).Message);
    }

    [Fact]
    public async Task A_key_service_can_replace_the_key_settings()
    {
        var settings = Good();
        foreach (var name in new[] { "Issuer:Key", "Issuer:Certificate", "Site:Key", "Site:Certificate" }) settings.Remove($"Bareproof:{name}");
        static StaticKeyRing Ring(NewKey key) => new(new CertifiedKey(new SoftwareSigningKey(Convert.FromBase64String(key.Key)), Convert.FromBase64String(key.Certificate)));
        await using var app = await StartAsync(settings, issuer: s => s.Keys = _ => Ring(Bank), site: s => s.Keys = _ => Ring(Shop));
        using var browser = app.Browser();
        Assert.Equal("Welcome", (await VisitAsync(app, browser)).Page);
    }

    [Fact]
    public void Bad_arguments_are_refused()
    {
        var services = new ServiceCollection();
        foreach (var address in new[] { "http://shop.example", "https://shop.example/", "https://shop.example/a", "https://Shop.example", "shop.example", "" })
            Assert.ThrowsAny<ArgumentException>(() => services.AddBareproofVerifier(address, s => s.Trust("Bank", MdocClaim.AgeOver18)));
        services.AddBareproofVerifier("https://shop.example", s =>
        {
            Assert.Throws<ArgumentException>(() => s.Trust("Bank"));
            Assert.Throws<ArgumentException>(() => s.Trust("", MdocClaim.AgeOver18));
            Assert.Throws<ArgumentException>(() => s.Trust("a:b", MdocClaim.AgeOver18));
            s.Trust("Bank", MdocClaim.AgeOver18);
            Assert.Throws<ArgumentException>(() => s.Trust("bank", Member)); // Settings ignore case.
        });
    }

    [Fact]
    public async Task Each_check_has_its_own_page_and_fact_even_under_a_prefix()
    {
        await using var app = await StartAsync(Good(), use: a =>
        {
            a.MapGroup("/shop").MapBareproofCheck("/wine/", MdocClaim.AgeOver18, async (http, result) => { await Task.Yield(); return Results.Text($"Wine {result.IsValid}"); });
            a.MapBareproofCheck("/club", Member, (_, result) => Results.Text($"Club {result.IsValid}"));
        });
        using var browser = app.Browser();
        var (page, _) = await VisitAsync(app, browser, "/shop/wine/");
        Assert.Equal("Wine True", page);

        // A proof of one fact does not open the page for another.
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var start = await browser.PostAsync("/age-check", null);
        var code = (await wallet.PresentAsync(start.Headers.Location!.OriginalString, _ => true))!.Split("#response_code=")[1];
        Assert.Equal("Club False", await (await browser.PostAsync("/club/finish", Code(code))).Content.ReadAsStringAsync());
        Assert.Equal("Welcome", await (await browser.PostAsync("/age-check/finish", Code(code))).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_check_works_in_an_app_with_a_path_base()
    {
        await using var app = await StartAsync(Good(), use: a => a.UsePathBase("/app").UseRouting());
        using var browser = app.Browser();
        (await browser.PostAsync("/app/age-check", null)).Dispose();
        Assert.Contains("action=\"/app/age-check/finish\"", await browser.GetStringAsync("/bareproof/return"));
    }

    [Fact]
    public async Task The_return_page_runs_only_its_own_script_and_cannot_be_framed_or_cached()
    {
        await using var app = await StartAsync(Good());
        using var browser = app.Browser();
        using (var early = await browser.GetAsync("/bareproof/return")) Assert.Equal(HttpStatusCode.BadRequest, early.StatusCode);
        (await browser.PostAsync("/age-check", null)).Dispose();
        using var reply = await browser.GetAsync("/bareproof/return");
        var page = await reply.Content.ReadAsStringAsync();
        var script = Regex.Match(page, "<script>(.*?)</script>", RegexOptions.Singleline).Groups[1].Value;
        var policy = reply.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains($"script-src 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)))}'", policy);
        foreach (var rule in new[] { "default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'" }) Assert.Contains(rule, policy);
        Assert.Equal("no-store", reply.Headers.CacheControl!.ToString());
        Assert.Equal("no-referrer", reply.Headers.GetValues("Referrer-Policy").Single());
        Assert.Contains("action=\"/age-check/finish\"", page);
    }

    [Theory]
    [InlineData("//evil.example", null)]
    [InlineData("/\\evil.example", null)]
    [InlineData("https://evil.example", null)]
    [InlineData("/", null)]
    [InlineData("/a\"><script>", "action=\"/a&quot;&gt;&lt;script&gt;\"")]
    public async Task The_return_page_sends_the_code_only_to_this_site(string cookie, string? expected)
    {
        await using var app = await StartAsync(Good());
        using var http = new HttpClient(app.Handler()) { BaseAddress = new("https://shop.example") };
        using var request = new HttpRequestMessage(HttpMethod.Get, "/bareproof/return") { Headers = { { "Cookie", "__Host-bareproof-check=" + Uri.EscapeDataString(cookie) } } };
        using var reply = await http.SendAsync(request);
        Assert.Equal(expected is null ? HttpStatusCode.BadRequest : HttpStatusCode.OK, reply.StatusCode);
        if (expected is not null) Assert.Contains(expected, await reply.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Requests_from_other_sites_and_bad_forms_are_refused()
    {
        await using var app = await StartAsync(Good());
        using var browser = app.Browser();
        foreach (var (site, path, status) in new[]
        {
            ("cross-site", "/age-check", HttpStatusCode.Forbidden), ("cross-site", "/age-check/finish", HttpStatusCode.Forbidden),
            ("same-origin", "/age-check", HttpStatusCode.SeeOther), ("none", "/age-check/finish", HttpStatusCode.OK),
        })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Headers = { { "Sec-Fetch-Site", site } } };
            using var reply = await browser.SendAsync(request);
            Assert.Equal(status, reply.StatusCode);
            if (status == HttpStatusCode.Forbidden) Assert.False(reply.Headers.Contains("Set-Cookie"));
        }
        using (var large = await browser.PostAsync("/age-check/finish", Code(new string('a', 1100)))) Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
        foreach (var body in new[] { "", "code", "code=a&code=b", "code=%zz", "other=1" })
            Assert.Equal("No: NotAnswered", await (await browser.PostAsync("/age-check/finish", new StringContent(body))).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task What_the_app_adds_applies_to_starting_and_finishing()
    {
        await using var app = await StartAsync(Good(), use: a => a.MapBareproofCheck("/quiet", MdocClaim.AgeOver18, Show).AddEndpointFilterFactory((_, _) => _ => ValueTask.FromResult<object?>(Results.StatusCode(418))));
        using var browser = app.Browser();
        foreach (var path in new[] { "/quiet", "/quiet/finish" }) Assert.Equal(418, (int)(await browser.PostAsync(path, null)).StatusCode);
    }

    [Fact]
    public async Task A_check_needs_the_short_setup()
    {
        await using var app = await LiveApp.StartAsync();
        Assert.Contains("BrowserProofs", Assert.Throws<InvalidOperationException>(() => app.App.MapBareproofCheck("/age-check", MdocClaim.AgeOver18, Show)).Message);
        using var browser = app.Browser();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/bareproof/return")).StatusCode);
    }
}
