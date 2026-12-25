using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;
using Bareproof.Core.Rules;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using Bareproof.Issuer.OpenId;
using Bareproof.Verifier.OpenId;

namespace Bareproof.Testing.Tests.Support;

internal sealed record Sent(string Method, string Url, string Body, IReadOnlyDictionary<string, string> Headers);

/// <summary>A real issuer and a real site behind a pretend network that can change what they reply.</summary>
internal sealed class Net : HttpMessageHandler, IAttributeSource, ITrustSource
{
    public const string IssuerId = "https://id.example";
    public const string Session = "session";
    public static readonly Fact Over18 = Fact.AgeAtLeast(18);
    public static readonly Fact Member = Fact.Define("member", 1, "example.club.facts.1", "Member", Rule.IsTrue("member"));
    public static readonly ProofPolicy Policy = ProofPolicy.Require(Over18.Claim);

    public TestClock Clock { get; } = new(TestKeys.Now);
    public OpenIdIssuer Issuer { get; }
    public OpenIdVerifier Site { get; }
    /// <summary>A second, honest site with its own key. It shares the store, as two sites of one company might.</summary>
    public OpenIdVerifier Bank { get; }
    public TestWallet Wallet { get; }
    public UserAttributes? User { get; set; } = new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)).Set("member", true);
    public TrustSnapshot Trust { get; set; } = Trusting(TestKeys.IssuerCertificate, Over18.Claim, Member.Claim);
    public ConcurrentQueue<Sent> Requests { get; } = [];
    public List<IssuerRefusal> Refusals { get; } = [];
    /// <summary>Gets the path and the honest reply, and may return another. </summary>
    public Func<string, HttpResponseMessage, HttpResponseMessage>? Change { get; set; }
    private readonly InMemoryTransactionStore _store;
    private readonly string _issuerHost;

    public Net(bool encrypt = true, OpenIdIssuerOptions? issuerOptions = null, params CertifiedKey[] issuerKeys)
    {
        var options = issuerOptions ?? new() { IssuerId = IssuerId, Facts = [Over18, Member] };
        _issuerHost = new Uri(options.IssuerId).Host;
        _store = new InMemoryTransactionStore(Clock);
        var secrets = new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["bareproof-nonce-keys"] = [new byte[32]] });
        Issuer = new OpenIdIssuer(options, new StaticKeyRing(issuerKeys is [] ? [TestKeys.CertifiedIssuer] : issuerKeys), secrets, this, _store, Clock, Refusals.Add);
        Site = MakeSite("shop.example", TestKeys.Site, encrypt);
        Bank = MakeSite("bank.example", new SoftwareSigningKey(TestKeys.Seed(70)), encrypt);
        Wallet = new TestWallet(this, this, Clock);
    }

    private OpenIdVerifier MakeSite(string host, ISigningKey key, bool encrypt)
    {
        var certificate = Certificates.CreateSiteAsync(key, host, TestKeys.NotBefore, TestKeys.NotAfter).Result;
        var options = new OpenIdVerifierOptions
        {
            Host = host, ResponseUriBase = $"https://{host}/response", RequestUriBase = $"https://{host}/request", ReturnUri = $"https://{host}/back", EncryptAnswers = encrypt,
        };
        return new OpenIdVerifier(options, new StaticKeyRing(new CertifiedKey(key, certificate)), this, _store, Clock);
    }

    public static TrustSnapshot Trusting(byte[] certificate, params MdocClaim[] claims) =>
        new([new Core.TrustedIssuer(new IssuerDescription(IssuerId, 2, [certificate]), claims.ToHashSet())], []);

    Task<UserAttributes?> IAttributeSource.GetAsync(string userId, CancellationToken ct) => Task.FromResult(User);
    ValueTask<TrustSnapshot> ITrustSource.GetAsync(CancellationToken ct) => ValueTask.FromResult(Trust);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var url = request.RequestUri!.AbsoluteUri;
        var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(ct);
        var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value));
        Requests.Enqueue(new Sent(request.Method.Method, url, Encoding.UTF8.GetString(body), headers));
        var type = request.Content?.Headers.ContentType?.ToString();
        string[] Header(string name) => headers.TryGetValue(name, out var value) ? [value] : [];

        var path = request.RequestUri.AbsolutePath;
        var host = request.RequestUri.Host == _issuerHost ? "id.example" : request.RequestUri.Host; // An issuer may have another address.
        var reply = (request.Method.Method, host, path) switch
        {
            ("GET", "id.example", "/.well-known/openid-credential-issuer") => Issuer.GetIssuerMetadata(),
            ("GET", "id.example", "/.well-known/oauth-authorization-server") => Issuer.GetServerMetadata(),
            ("POST", "id.example", "/nonce") => await Issuer.CreateNonceAsync(ct),
            ("POST", "id.example", "/token") => await Issuer.TokenAsync(type, body, Header("DPoP"), ct),
            ("POST", "id.example", "/credential") => await Issuer.CredentialAsync(type, body, Header("Authorization"), Header("DPoP"), ct),
            ("GET", "shop.example" or "bank.example", _) when path.StartsWith("/request/") => await At(request.RequestUri.Host).GetRequestObjectAsync(path["/request/".Length..], ct),
            ("POST", "shop.example" or "bank.example", _) when path.StartsWith("/response/") => await At(request.RequestUri.Host).ReceiveAnswerAsync(path["/response/".Length..], type, body, ct),
            _ => throw new InvalidOperationException($"Nobody is at {url}."),
        };
        var message = new HttpResponseMessage((HttpStatusCode)reply.Status) { Content = Content(reply.Body, reply.ContentType), RequestMessage = request };
        return Change?.Invoke(path, message) ?? message;
    }

    private OpenIdVerifier At(string host) => host == "shop.example" ? Site : Bank;

    public static StringContent Content(string body, string type = "application/json") =>
        new(body, Encoding.UTF8, System.Net.Http.Headers.MediaTypeHeaderValue.Parse(type));

    /// <summary>Changes the JSON of one reply.</summary>
    public void ChangeJson(string path, Action<JsonObject> change) => Change = (actual, reply) =>
    {
        if (!actual.StartsWith(path, StringComparison.Ordinal)) return reply;
        var json = JsonNode.Parse(reply.Content.ReadAsStringAsync().Result)!.AsObject();
        change(json);
        reply.Content = Content(json.ToJsonString());
        return reply;
    };

    /// <summary>Changes the site's request and signs it again, so that only the change is wrong.</summary>
    public void ChangeRequest(Action<JsonObject> changeClaims, Action<JsonObject>? changeHeader = null, SoftwareSigningKey? key = null, string type = "oauth-authz-req+jwt") => Change = (path, reply) =>
    {
        if (!path.StartsWith("/request/", StringComparison.Ordinal)) return reply;
        var parts = reply.Content.ReadAsStringAsync().Result.Split('.');
        JsonObject Part(int i) => JsonNode.Parse(Base64Url.Decode(parts[i]))!.AsObject();
        var (header, claims) = (Part(0), Part(1));
        changeClaims(claims);
        changeHeader?.Invoke(header);
        reply.Content = Content(SignedJwt.CreateAsync(key ?? TestKeys.Site, type, header, claims).Result, "application/oauth-authz-req+jwt");
        return reply;
    };

    public async Task<CredentialOffer> OfferAsync(Fact? fact = null, bool withCode = true) => (await Issuer.CreateOfferAsync("user", (fact ?? Over18).Id, withCode))!;

    public async Task<int> CollectAsync(int count = 3, Fact? fact = null)
    {
        var offer = await OfferAsync(fact);
        return await Wallet.CollectAsync(offer.Link, offer.TransactionCode, count);
    }

    public async Task<string> AskAsync(ProofPolicy? policy = null, ProofFlow flow = ProofFlow.SameDevice, string session = Session) =>
        (await Site.CreateRequestAsync(session, policy ?? Policy, flow)).Link;

    public Task<ProofResult> CompleteAsync(string? redirect, ProofPolicy? policy = null, string session = Session) =>
        Site.CompleteAsync(session, policy ?? Policy, redirect?.Split("#response_code=")[1]);

    public Sent[] SentTo(string path) => [.. Requests.Where(r => new Uri(r.Url).AbsolutePath.StartsWith(path, StringComparison.Ordinal))];
}
