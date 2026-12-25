using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using Bareproof.Verifier.OpenId;

namespace Bareproof.Verifier.Tests.Support;

/// <summary>Everything a site depends on, with ways to break each part.</summary>
internal sealed class Site : ITrustSource, IKeyRing
{
    public const string Session = "session-cookie-1";
    public const string IssuerId = "https://id.example";
    public static readonly MdocClaim Member = new("example.club.facts.1", "example.club.facts.1", "member_v1");
    public static readonly MdocClaim Resident = new("example.city.facts.1", "example.city.facts.1", "resident_v1");
    public static readonly ProofPolicy Over18 = ProofPolicy.Require(MdocClaim.AgeOver18);
    private static readonly byte[] Certificate = Certificates.CreateSiteAsync(TestKeys.Site, "shop.example", TestKeys.NotBefore, TestKeys.NotAfter).Result;

    public TestClock Clock { get; } = new(TestKeys.Now);
    public SpyStore Store { get; }
    public KeySet Keys { get; set; } = new([new CertifiedKey(TestKeys.Site, Certificate)], []);
    public TrustSnapshot Trust { get; set; } = Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18, Member, Resident);
    public Exception? TrustFailure { get; set; }
    public OpenIdVerifierOptions Options { get; set; } = new()
    {
        Host = "shop.example",
        ResponseUriBase = "https://shop.example/bareproof/response",
        RequestUriBase = "https://shop.example/bareproof/request",
        ReturnUri = "https://shop.example/age-check",
    };

    private OpenIdVerifier? _verifier;
    public OpenIdVerifier Verifier => _verifier ??= NewVerifier();

    public Site() => Store = new SpyStore(new InMemoryTransactionStore(Clock));

    public OpenIdVerifier NewVerifier() => new(Options, this, this, Store, Clock);

    public static TrustSnapshot Trusting(byte[] certificate, params MdocClaim[] claims) =>
        new([new Core.TrustedIssuer(new IssuerDescription(IssuerId, 2, [certificate]), claims.ToHashSet())], []);

    ValueTask<TrustSnapshot> ITrustSource.GetAsync(CancellationToken ct) => TrustFailure is null ? ValueTask.FromResult(Trust) : throw TrustFailure;
    ValueTask<KeySet> IKeyRing.GetAsync(CancellationToken ct) => ValueTask.FromResult(Keys);

    /// <summary>Starts a request, and reads it as a wallet would.</summary>
    public async Task<Asked> AskAsync(ProofPolicy? policy = null, ProofFlow flow = ProofFlow.SameDevice, string session = Session) =>
        await ReadAsync(await Verifier.CreateRequestAsync(session, policy ?? Over18, flow));

    public async Task<Asked> ReadAsync(ProofRequest request)
    {
        var requestId = HttpUtility.ParseQueryString(new Uri(request.Link).Query)["request_uri"]!.Split('/')[^1];
        var reply = await Verifier.GetRequestObjectAsync(requestId);
        Assert.Equal((200, "application/oauth-authz-req+jwt"), (reply.Status, reply.ContentType));
        return new Asked(this, request.Link, requestId, SignedJwt.Parse(reply.Body, "oauth-authz-req+jwt", 100_000));
    }

    public Task<ProofResult> CompleteAsync(string? code, ProofPolicy? policy = null, string session = Session) =>
        Verifier.CompleteAsync(session, policy ?? Over18, code);
}

/// <summary>A request, with what a wallet needs to answer it.</summary>
internal sealed class Asked(Site site, string link, string requestId, SignedJwt jwt)
{
    public string Link => link;
    public string RequestId => requestId;
    public SignedJwt Jwt => jwt;
    public string Text(string name) => jwt.Claims.GetProperty(name).GetString()!;
    public string AnswerId => Text("response_uri").Split('/')[^1];
    public JsonElement? Key => jwt.Claims.GetProperty("client_metadata").TryGetProperty("jwks", out var jwks) ? jwks.GetProperty("keys")[0] : null;
    public byte[] Transcript => SessionTranscript.ForRedirect(Text("client_id"), Text("nonce"), Key is { } k ? AnswerEncryption.Thumbprint(k) : null, Text("response_uri"));

    /// <summary>A valid device response for one claim, with its own device key unless given.</summary>
    public async Task<byte[]> ProveAsync(MdocClaim? claim = null, ISigningKey? device = null, byte[]? transcript = null, CertifiedKey? issuer = null, ValidityPeriod? dates = null)
    {
        device ??= new SoftwareSigningKey(MlDsa.GenerateSeed());
        var credential = await IssuerSigned.CreateAsync(issuer ?? TestKeys.CertifiedIssuer, claim ?? MdocClaim.AgeOver18, device.PublicKey, dates ?? ValidityPeriod.For(TestKeys.Now, 2));
        return await DeviceResponse.CreateAsync(credential, device, transcript ?? Transcript);
    }

    public static JsonObject Token(params (string Id, byte[] Response)[] entries)
    {
        var token = new JsonObject();
        foreach (var (id, response) in entries) token[id] = new JsonArray(Base64Url.Encode(response));
        return token;
    }

    public Dictionary<string, string> Form(JsonNode? token, string? state = null)
    {
        state ??= Text("state");
        if (Key is not { } key) return new() { ["state"] = state, ["vp_token"] = token!.ToJsonString() };
        return new() { ["response"] = AnswerEncryption.Encrypt(key, Encoding.UTF8.GetBytes(new JsonObject { ["vp_token"] = token, ["state"] = state }.ToJsonString())) };
    }

    public Task<ProtocolReply> SendAsync(byte[] response) => SendAsync(Token(("proof", response)));
    public Task<ProtocolReply> SendAsync(JsonNode? token) => PostAsync(Form(token));

    public Task<ProtocolReply> PostAsync(Dictionary<string, string> form, OpenIdVerifier? verifier = null, string contentType = "application/x-www-form-urlencoded") =>
        PostBytesAsync(Encode(form), verifier, contentType);

    public Task<ProtocolReply> PostBytesAsync(byte[] body, OpenIdVerifier? verifier = null, string? contentType = "application/x-www-form-urlencoded") =>
        (verifier ?? site.Verifier).ReceiveAnswerAsync(AnswerId, contentType, body);

    public static byte[] Encode(Dictionary<string, string> form) => new FormUrlEncodedContent(form).ReadAsByteArrayAsync().Result;

    /// <summary>The code from a same-device reply.</summary>
    public static string Code(ProtocolReply reply)
    {
        Assert.Equal((200, "application/json"), (reply.Status, reply.ContentType));
        var uri = JsonElement.Parse(reply.Body).GetProperty("redirect_uri").GetString()!;
        Assert.StartsWith("https://shop.example/age-check#response_code=", uri);
        return uri.Split('=')[1];
    }
}

/// <summary>Records what is stored, and can run something just before a chosen call.</summary>
internal sealed class SpyStore(ITransactionStore inner) : ITransactionStore
{
    private int _calls;

    public ConcurrentQueue<byte[]> Written { get; } = [];
    public int Calls => _calls;
    /// <summary>Gets the number of the call, from 1.</summary>
    public Func<int, Task>? Before { get; set; }

    /// <summary>When the caller has gone, does the work but loses the reply, as a store over a network may.</summary>
    public bool HonoursCancel { get; set; }

    public void Reset() => (_calls, Before) = (0, null);

    private async Task Enter(params byte[][] data)
    {
        foreach (var item in data) Written.Enqueue(item);
        var call = Interlocked.Increment(ref _calls);
        if (Before is { } before) await before(call);
    }

    private T Leave<T>(T result, CancellationToken ct)
    {
        if (HonoursCancel) ct.ThrowIfCancellationRequested();
        return result;
    }

    public async Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
    {
        await Enter(owner, key, value);
        return Leave(await inner.TryAddAsync(owner, key, value, expiresAt, ownerLimit), ct);
    }

    public async Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default)
    {
        await Enter(owner);
        await inner.RemoveOwnerAsync(owner);
        Leave(true, ct);
    }

    public async Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default)
    {
        await Enter(key);
        return Leave(await inner.GetAsync(key), ct);
    }

    public async Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        await Enter(key);
        return Leave(await inner.TakeAsync(key), ct);
    }

    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => throw new NotSupportedException("The verifier needs no marks.");
}
