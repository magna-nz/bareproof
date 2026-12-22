// An issuer and a shop in one web server, and a pretend wallet that visits both. The people are made up.
// In real use the issuer, the shop and the wallet belong to different organisations and run on different machines.
using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Testing;
using Bareproof.Verifier.AspNetCore;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Over18;

// The issuer's own rule, beside the standard "over 18": a resident who is at least 60.
var over18 = Fact.AgeAtLeast(18);
var seniorResident = Fact.Define("senior_resident", version: 1, docType: "example.city.facts.1", name: "Resident aged 60 or over",
    Rule.All(Rule.AgeAtLeast("birth_date", 60), Rule.Equal("city", "Springfield")));

// Keys. In production the seeds live in a secret store: see "Keys and storage" in the docs.
var monday = ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;
var issuerKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
var issuerCertificate = await Certificates.CreateIssuerAsync(issuerKey, "Example City", monday, monday.AddYears(1));
var shopKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
var shopCertificate = await Certificates.CreateSiteAsync(shopKey, "shop.example", monday, monday.AddYears(1));
var trust = new StaticTrustSource(new TrustSnapshot(
    [new TrustedIssuer(new IssuerDescription("https://id.example", 2, [issuerCertificate]), new HashSet<MdocClaim> { over18.Claim, seniorResident.Claim })], []));

var builder = LocalNetwork.CreateBuilder("id.example", "shop.example");
builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore()); // One server only. Use Redis for more.

// The issuer.
builder.Services.AddSingleton<ISecretSource>(new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["bareproof-nonce-keys"] = [RandomNumberGenerator.GetBytes(32)] }));
builder.Services.AddBareproofIssuer<CityRecords>(new() { IssuerId = "https://id.example", Facts = [over18, seniorResident] }, _ => new StaticKeyRing(new CertifiedKey(issuerKey, issuerCertificate)));

// The shop.
builder.Services.AddSingleton<ITrustSource>(trust);
builder.Services.AddBareproofVerifier(new()
{
    Host = "shop.example", RequestUriBase = "https://shop.example/proof/request", ResponseUriBase = "https://shop.example/proof/response", ReturnUri = "https://shop.example/wine",
}, _ => new StaticKeyRing(new CertifiedKey(shopKey, shopCertificate)));

// Anyone can call the wallet addresses, and the page that starts a proof, so limit how often each visitor may.
builder.Services.AddRateLimiter(limits =>
{
    limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    limits.AddPolicy("visitors", http => RateLimitPartition.GetFixedWindowLimiter(http.Connection.RemoteIpAddress,
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 60, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();
app.UseRateLimiter();
app.MapBareproofIssuer().RequireRateLimiting("visitors");
app.MapBareproofVerifier().RequireRateLimiting("visitors");

var needsOver18 = ProofPolicy.Require(over18.Claim);
app.MapPost("/wine/start", async (HttpContext http, BrowserProofs proofs) => (await proofs.StartAsync(http, needsOver18, ProofFlow.SameDevice)).Link).RequireRateLimiting("visitors");
app.MapPost("/wine/finish", async (HttpContext http, BrowserProofs proofs, string code) => (await proofs.FinishAsync(http, needsOver18, code)).IsValid ? "Welcome to the wine section." : "We could not check your age.");
await app.StartAsync();

var network = new LocalNetwork(app);
var issuer = app.Services.GetRequiredService<OpenIdIssuer>();
var wallet = new TestWallet(network.CreateHandler(), trust);
using var browser = new HttpClient(network.CreateHandler());

Console.WriteLine("1. Alice signs in to the city's website, which gives her wallet some credentials.");
var offer = await issuer.CreateOfferAsync("alice", over18.Id) ?? throw new InvalidOperationException("Not over 18.");
Console.WriteLine($"   Collected {await wallet.CollectAsync(offer.Link, offer.TransactionCode)}.");

Console.WriteLine("2. She is 36, so the city will not say she is a senior resident.");
Console.WriteLine($"   Offered: {await issuer.CreateOfferAsync("alice", seniorResident.Id) is not null}.");

Console.WriteLine("3. She visits the shop's wine section, twice.");
for (var visit = 1; visit <= 2; visit++)
{
    var link = await PostAsync("https://shop.example/wine/start");
    var next = await wallet.PresentAsync(link, ask =>
    {
        Console.WriteLine($"   Wallet: tell {ask.Host} \"{ask.Facts.Single().Claim.Element}\"? Alice taps yes.");
        return true;
    });
    // In a browser, a small script on the return page reads the code after the #.
    Console.WriteLine($"   Shop: {await PostAsync("https://shop.example/wine/finish?code=" + next!.Split("#response_code=")[1])}");
}
Console.WriteLine($"   Each proof used up one credential. {wallet.CredentialsLeft(over18.Claim)} left. Nothing in the two proofs shows they came from the same person.");
await app.StopAsync();

async Task<string> PostAsync(string url)
{
    using var reply = await browser.PostAsync(url, null);
    return await reply.EnsureSuccessStatusCode().Content.ReadAsStringAsync();
}

/// <summary>The issuer's own user records. Never sent anywhere.</summary>
internal sealed class CityRecords : IAttributeSource
{
    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) => Task.FromResult(userId == "alice"
        ? new UserAttributes().Set("birth_date", new DateOnly(1990, 4, 12)).Set("city", "Springfield")
        : null);
}
