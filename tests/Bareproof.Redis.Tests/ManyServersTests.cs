using System.Net;
using System.Text;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.OpenId;
using Bareproof.Testing;
using Bareproof.Verifier.OpenId;
using StackExchange.Redis;

namespace Bareproof.Redis.Tests;

/// <summary>Every request goes to the other of two issuers, or two sites, that share nothing but Redis and their keys.</summary>
public class ManyServersTests
{
    private sealed class Farm : HttpMessageHandler, IAttributeSource
    {
        private int _next;
        public required OpenIdIssuer[] Issuers { get; init; }
        public required OpenIdVerifier[] Sites { get; init; }
        public OpenIdIssuer Issuer => Issuers[Interlocked.Increment(ref _next) % 2];
        public OpenIdVerifier Site => Sites[Interlocked.Increment(ref _next) % 2];

        public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) => Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)));

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct);
            var type = request.Content?.Headers.ContentType?.ToString();
            string[] Header(string name) => request.Headers.TryGetValues(name, out var values) ? [.. values] : [];
            var path = request.RequestUri!.AbsolutePath;
            var last = path.Split('/')[^1];
            var reply = path switch
            {
                "/.well-known/openid-credential-issuer" => Issuer.GetIssuerMetadata(),
                "/.well-known/oauth-authorization-server" => Issuer.GetServerMetadata(),
                "/nonce" => await Issuer.CreateNonceAsync(ct),
                "/token" => await Issuer.TokenAsync(type, body, Header("DPoP"), ct),
                "/credential" => await Issuer.CredentialAsync(type, body, Header("Authorization"), Header("DPoP"), ct),
                _ when request.Method == HttpMethod.Get => await Site.GetRequestObjectAsync(last, ct),
                _ => await Site.ReceiveAnswerAsync(last, type, body, ct),
            };
            return new((HttpStatusCode)reply.Status) { RequestMessage = request, Content = new StringContent(reply.Body, Encoding.UTF8, System.Net.Http.Headers.MediaTypeHeaderValue.Parse(reply.ContentType)) };
        }
    }

    [Fact]
    public async Task Stopping_a_user_still_works_after_a_server_with_a_slow_clock_saved_for_them()
    {
        var redis = await Server.GetAsync();
        var store = new RedisTransactionStore(redis, new() { KeyPrefix = Server.NewPrefix() });
        var monday = ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;
        var issuerKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var certificate = await Certificates.CreateIssuerAsync(issuerKey, "Test", monday, monday.AddYears(1));
        var keys = new StaticKeyRing(new CertifiedKey(issuerKey, certificate));
        var trust = new StaticTrustSource(new([new Core.TrustedIssuer(new IssuerDescription("https://id.example", 2, [certificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []));
        var secrets = new TextSecretSource(_ => Convert.ToBase64String(new byte[32]));
        var users = new Farm { Issuers = [], Sites = [] };
        OpenIdIssuer Issuer(TimeProvider clock) => new(new() { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)] }, keys, secrets, users, store, clock);
        var right = Issuer(TimeProvider.System);
        using var farm = new Farm { Issuers = [right, right], Sites = [] };

        var offer = (await right.CreateOfferAsync("user", "age_over_18"))!;
        // An hour behind, so what it saves has expired by Redis's clock.
        Assert.NotNull(await Issuer(new HourBehind()).CreateOfferAsync("user", "age_over_18"));
        await right.StopUserAsync("user");

        await Assert.ThrowsAsync<WalletRefusedException>(() => new TestWallet(farm, trust).CollectAsync(offer.Link, offer.TransactionCode));
    }

    private sealed class HourBehind : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => base.GetUtcNow().AddHours(-1);
    }

    [Fact]
    public async Task Issuing_refilling_proving_and_stopping_work_across_servers()
    {
        var first = await Server.GetAsync();
        await using var second = await Server.ConnectAsync();
        var prefix = Server.NewPrefix();
        ITransactionStore[] stores = [.. new IConnectionMultiplexer[] { first, second }.Select(r => new RedisTransactionStore(r, new() { KeyPrefix = prefix }))];

        var monday = ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;
        var (issuerKey, siteKey) = (new SoftwareSigningKey(MlDsa.GenerateSeed()), new SoftwareSigningKey(MlDsa.GenerateSeed()));
        var issuerCertificate = await Certificates.CreateIssuerAsync(issuerKey, "Test", monday, monday.AddYears(1));
        var issuerKeys = new StaticKeyRing(new CertifiedKey(issuerKey, issuerCertificate));
        var siteKeys = new StaticKeyRing(new CertifiedKey(siteKey, await Certificates.CreateSiteAsync(siteKey, "shop.example", monday, monday.AddYears(1))));
        var trust = new StaticTrustSource(new([new Core.TrustedIssuer(new IssuerDescription("https://id.example", 2, [issuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []));
        var secrets = new TextSecretSource(_ => Convert.ToBase64String(new byte[32]));
        var users = new Farm { Issuers = [], Sites = [] };
        using var farm = new Farm
        {
            Issuers = [.. stores.Select(s => new OpenIdIssuer(new() { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)] }, issuerKeys, secrets, users, s))],
            Sites = [.. stores.Select(s => new OpenIdVerifier(new() { Host = "shop.example", RequestUriBase = "https://shop.example/q", ResponseUriBase = "https://shop.example/a", ReturnUri = "https://shop.example/" }, siteKeys, trust, s))],
        };

        var wallet = new TestWallet(farm, trust);
        var offer = (await farm.Issuer.CreateOfferAsync("user", "age_over_18"))!;
        Assert.Equal(4, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 4));
        await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.CollectAsync(offer.Link, offer.TransactionCode));
        Assert.Equal(4, await wallet.RefillAsync(MdocClaim.AgeOver18, 4));

        var policy = ProofPolicy.Require(MdocClaim.AgeOver18);
        for (var i = 0; i < 8; i++)
        {
            var link = (await farm.Site.CreateRequestAsync("session", policy, ProofFlow.SameDevice)).Link;
            var code = (await wallet.PresentAsync(link, _ => true))!.Split("#response_code=")[1];
            var results = await Task.WhenAll(farm.Sites.Select(s => s.CompleteAsync("session", policy, code)));
            Assert.Single(results, r => r.IsValid); // Only one server can read it.
        }

        await farm.Issuer.StopUserAsync("user");
        await Assert.ThrowsAsync<WalletRefusedException>(() => wallet.RefillAsync(MdocClaim.AgeOver18));
        foreach (var issuer in farm.Issuers) await issuer.CheckReadyAsync();
        foreach (var site in farm.Sites) await site.CheckReadyAsync();
    }
}
