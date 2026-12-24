// An issuer and a shop in one web server, and a pretend wallet that visits both. The people are made up.
// In real use the issuer, the shop and the wallet belong to different organisations and run on different machines.
using System.Net;
using System.Threading.RateLimiting;
using Bareproof.Core;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Testing;
using Bareproof.Verifier.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Over18;

// The issuer's own rule, beside the standard "over 18": a resident who is at least 60.
var over18 = Fact.AgeAtLeast(18);
var seniorResident = Fact.Define("senior_resident", version: 1, docType: "example.city.facts.1", name: "Resident aged 60 or over",
    Rule.All(Rule.AgeAtLeast("birth_date", 60), Rule.Equal("city", "Springfield")));

var builder = LocalNetwork.CreateBuilder("id.example", "shop.example");

// The issuer. In production, leave out UseDevelopmentDefaults and put real keys in the settings: see "Keys and storage" in the docs.
builder.Services.AddBareproofIssuer<CityRecords>("https://id.example", city =>
{
    city.Facts.Add(over18);
    city.Facts.Add(seniorResident);
    city.UseDevelopmentDefaults();
});

// The shop. In development it trusts the issuer in the same app. In production the city gives it a text to put in the settings.
builder.Services.AddBareproofVerifier("https://shop.example", shop =>
{
    shop.Trust("ExampleCity", over18.Claim);
    shop.UseDevelopmentDefaults();
});

// Anyone can call the wallet addresses, and the page that starts a proof, so limit how often each visitor may.
builder.Services.AddRateLimiter(limits =>
{
    limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Marks which addresses have the two limits below.
    limits.AddPolicy("visitors", _ => RateLimitPartition.GetNoLimiter(""));
    // A customer can have thousands of IPv6 /64 networks inside one /48. The smaller limit is first, so that one visitor cannot use up the shared one.
    limits.GlobalLimiter = PartitionedRateLimiter.CreateChained(PerMinute(60, bits: 64), PerMinute(600, bits: 48));
});

var app = builder.Build();
app.UseRateLimiter();
app.MapBareproofIssuer().RequireRateLimiting("visitors");
app.MapBareproofVerifier().RequireRateLimiting("visitors");

// The page has one button: <form method="post" action="/wine"><button>Prove I'm over 18</button></form>
app.MapBareproofCheck("/wine", over18.Claim, (http, result) => Results.Text(result.IsValid ? "Welcome to the wine section." : "We could not check your age.")).RequireRateLimiting("visitors");
await app.StartAsync();

var network = new LocalNetwork(app);
var issuer = app.Services.GetRequiredService<OpenIdIssuer>();
var wallet = new TestWallet(network.CreateHandler(), app.Services.GetRequiredService<ITrustSource>());
using var browser = new HttpClient(network.CreateHandler());

Console.WriteLine("1. Alice signs in to the city's website, which gives her wallet some credentials.");
var offer = await issuer.CreateOfferAsync("alice", over18.Id) ?? throw new InvalidOperationException("Not over 18.");
Console.WriteLine($"   Collected {await wallet.CollectAsync(offer.Link, offer.TransactionCode)}.");

Console.WriteLine("2. She is 36, so the city will not say she is a senior resident.");
Console.WriteLine($"   Offered: {await issuer.CreateOfferAsync("alice", seniorResident.Id) is not null}.");

Console.WriteLine("3. She visits the shop's wine section, twice.");
for (var visit = 1; visit <= 2; visit++)
{
    using var start = await browser.PostAsync("https://shop.example/wine", null);
    var next = await wallet.PresentAsync(start.Headers.Location!.OriginalString, ask =>
    {
        Console.WriteLine($"   Wallet: tell {ask.Host} \"{ask.Facts.Single().Claim.Element}\"? Alice taps yes.");
        return true;
    });
    // In a browser, the page at that address does this by itself.
    using var finish = await browser.PostAsync("https://shop.example/wine/finish", new FormUrlEncodedContent([new("code", next!.Split("#response_code=")[1])]));
    Console.WriteLine($"   Shop: {await finish.EnsureSuccessStatusCode().Content.ReadAsStringAsync()}");
}
Console.WriteLine($"   Each proof used up one credential. {wallet.CredentialsLeft(over18.Claim)} left. Nothing in the two proofs shows they came from the same person.");
await app.StopAsync();

// The network a visitor is in. One home or phone has at least a whole IPv6 /64, so its addresses must share a limit.
static string Network(HttpContext http, int bits)
{
    var address = http.Connection.RemoteIpAddress ?? IPAddress.None;
    if (address.IsIPv4MappedToIPv6)
    {
        address = address.MapToIPv4();
    }
    // All of an IPv4 address, or the start of an IPv6 one.
    return Convert.ToHexString(address.GetAddressBytes().Take(bits / 8).ToArray());
}

static PartitionedRateLimiter<HttpContext> PerMinute(int calls, int bits) => PartitionedRateLimiter.Create<HttpContext, string>(http =>
    http.GetEndpoint()?.Metadata.GetMetadata<EnableRateLimitingAttribute>() is null
        ? RateLimitPartition.GetNoLimiter("")
        : RateLimitPartition.GetFixedWindowLimiter(Network(http, bits), _ => new FixedWindowRateLimiterOptions { PermitLimit = calls, Window = TimeSpan.FromMinutes(1) }));

/// <summary>The issuer's own user records. Never sent anywhere.</summary>
internal sealed class CityRecords : IAttributeSource
{
    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) => Task.FromResult(userId == "alice"
        ? new UserAttributes().Set("birth_date", new DateOnly(1990, 4, 12)).Set("city", "Springfield")
        : null);
}
