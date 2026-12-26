using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading.RateLimiting;
using Bareproof.AspNetCore.Tests.Support;
using Bareproof.Core;
using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Testing;
using Bareproof.Verifier.AspNetCore;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace Bareproof.AspNetCore.Tests;

public class HostingTests
{
    [Theory]
    [InlineData("SameDevice")]
    [InlineData("OtherDevice")]
    public async Task Over_18_over_real_https(string flow)
    {
        await using var app = await LiveApp.StartAsync();
        var wallet = app.Wallet();
        var user = $"user-{flow}";
        var offer = (await app.OfferAsync(user))!;
        Assert.Equal(3, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 3));
        Assert.Equal(2, await wallet.RefillAsync(MdocClaim.AgeOver18, 2));

        using var browser = app.Browser();
        var link = await LiveApp.PostAsync(browser, $"/ask?flow={flow}");
        Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, "/finish"));
        var next = await wallet.PresentAsync(link, _ => true);
        Assert.Equal(flow == "SameDevice", next is not null);
        var finish = next is null ? "/finish" : "/finish?code=" + next.Split("#response_code=")[1];

        using (var stranger = app.Browser()) Assert.Equal("NotAnswered", await LiveApp.PostAsync(stranger, finish));
        Assert.Equal("None", await LiveApp.PostAsync(browser, finish));
        Assert.Equal("NotAnswered", await LiveApp.PostAsync(browser, finish));

        // The user's records were asked for in a new scope each time, which was then closed.
        Assert.True(Users.Disposed[user] >= 5);
        // Nothing secret in any log, at any level, from the libraries. ASP.NET itself logs addresses, which hold only the random IDs.
        foreach (var secret in new[] { offer.TransactionCode!, user, "eyJ" }) Assert.DoesNotContain(secret, app.Logs.All);
    }

    [Fact]
    public async Task Every_reply_forbids_caching_and_guessing_the_type()
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        var form = new StringContent("grant_type=x", Encoding.UTF8, "application/x-www-form-urlencoded");
        foreach (var (reply, status, type) in new[]
        {
            (await http.GetAsync("https://id.example/.well-known/openid-credential-issuer"), 200, "application/json"),
            (await http.GetAsync("https://id.example/.well-known/oauth-authorization-server"), 200, "application/json"),
            (await http.PostAsync("https://id.example/nonce", null), 200, "application/json"),
            (await http.PostAsync("https://id.example/token", form), 400, "application/json"),
            (await http.PostAsync("https://id.example/credential", null), 401, "application/json"),
            (await http.GetAsync("/bareproof/request/x"), 404, "application/json"),
            (await http.PostAsync("/bareproof/response/x", form), 400, "application/json"),
            (await http.GetAsync(System.Web.HttpUtility.ParseQueryString(new Uri(await LiveApp.PostAsync(http, "/ask?flow=SameDevice")).Query)["request_uri"]), 200, "application/oauth-authz-req+jwt"),
        })
        {
            Assert.Equal((status, type), ((int)reply.StatusCode, reply.Content.Headers.ContentType!.ToString()));
            Assert.Equal("no-store", reply.Headers.CacheControl!.ToString());
            Assert.Equal("nosniff", reply.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.NotEmpty(await reply.Content.ReadAsStringAsync());
            Assert.Equal(status == 401 ? "DPoP algs=\"ML-DSA-65\"" : null, reply.Headers.WwwAuthenticate.SingleOrDefault()?.ToString());
        }
    }

    [Theory]
    [InlineData("https://id.example/token", 16 * 1024)]
    [InlineData("https://shop.example/bareproof/response/x", 256 * 1024)]
    public async Task Large_bodies_are_refused_with_or_without_a_stated_length(string url, int limit)
    {
        await using var app = await LiveApp.StartAsync();
        foreach (var isChunked in new[] { false, true })
        {
            foreach (var (size, isTooLarge) in new[] { (limit, false), (limit + 1, true) })
            {
                using var http = app.Browser();
                using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(new byte[size]) };
                request.Content.Headers.ContentType = new("application/x-www-form-urlencoded");
                if (isChunked) request.Headers.TransferEncodingChunked = true;
                using var reply = await http.SendAsync(request);
                Assert.Equal(isTooLarge, reply.StatusCode == HttpStatusCode.RequestEntityTooLarge);
                if (isTooLarge) Assert.Equal("""{"error":"invalid_request"}""", await reply.Content.ReadAsStringAsync());
            }
        }
    }

    [Fact]
    public async Task A_batch_request_may_be_1_MiB_and_no_more()
    {
        await using var app = await LiveApp.StartAsync();
        foreach (var isChunked in new[] { false, true })
        {
            var size = 1024 * 1024 + 1;
            var credentials = new ChangedCredentialRequests(app.Handler(), body => new ByteArrayContent([.. body, .. Enumerable.Repeat((byte)' ', size - body.Length)]), isChunked);
            var wallet = new TestWallet(credentials, app.Trust);
            var offer = (await app.OfferAsync())!;
            await Assert.ThrowsAnyAsync<Exception>(() => wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, credentials.Status);

            size--;
            offer = (await app.OfferAsync())!;
            Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        }
    }

    /// <summary>Otherwise anyone could fill the memory by starting many large requests and finishing none.</summary>
    [Theory]
    [InlineData("/credential", 1024 * 1024, "401")]
    [InlineData("/token", 16 * 1024 + 1, "413")]
    public async Task A_stranger_is_refused_before_a_large_body_is_read(string path, int size, string status)
    {
        await using var app = await LiveApp.StartAsync();
        await using var connection = await StartRequestAsync(app, $"POST {path} HTTP/1.1\r\nHost: id.example\r\nContent-Type: application/json\r\nContent-Length: {size}\r\n\r\n");
        Assert.StartsWith($"HTTP/1.1 {status} ", await ReadStartAsync(connection));
    }

    /// <summary>Nothing more is sent after the first few bytes. The clock runs 100 times too fast.</summary>
    [Theory]
    [InlineData("id.example", "/token")]
    [InlineData("shop.example", "/bareproof/response/x")]
    public async Task An_unfinished_body_is_given_up_after_30_seconds(string host, string path)
    {
        var clock = new FastClock();
        await using var app = await LiveApp.StartAsync(b => UseOnlyOurTimeLimit(b, clock));
        await using var connection = await StartRequestAsync(app, $"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\ngrant_type=");
        Assert.StartsWith("HTTP/1.1 408 ", await ReadStartAsync(connection));
        Assert.Contains(TimeSpan.FromSeconds(30), clock.Timers);
    }

    [Fact]
    public async Task An_unfinished_batch_request_is_given_up_too_and_the_token_still_works()
    {
        await using var app = await LiveApp.StartAsync(b => UseOnlyOurTimeLimit(b, new FastClock()));
        var captured = new CapturedCredentialRequest(app.Handler());
        var offer = (await app.OfferAsync())!;
        await Assert.ThrowsAnyAsync<Exception>(() => new TestWallet(captured, app.Trust).CollectAsync(offer.Link, offer.TransactionCode, 1));
        var half = captured.Body.Length / 2;

        await using (var slow = await StartRequestAsync(app, captured.Head + captured.Body[..half])) Assert.StartsWith("HTTP/1.1 408 ", await ReadStartAsync(slow));
        await using (var whole = await StartRequestAsync(app, captured.Head + captured.Body)) Assert.StartsWith("HTTP/1.1 200 ", await ReadStartAsync(whole));
    }

    [Theory]
    [InlineData("application/x-www-form-urlencoded", "unsupported_grant_type")]
    [InlineData("application/x-www-form-urlencoded, application/x-www-form-urlencoded", "unsupported_grant_type")]
    [InlineData("application/x-www-form-urlencoded, text/plain", "invalid_request")]
    [InlineData("text/plain", "invalid_request")]
    [InlineData(null, "invalid_request")]
    public async Task The_content_type_may_be_repeated_but_not_changed(string? type, string error)
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        var content = new ByteArrayContent("grant_type=x"u8.ToArray());
        if (type is not null) content.Headers.TryAddWithoutValidation("Content-Type", type);
        using var reply = await http.PostAsync("https://id.example/token", content);
        Assert.Equal($$"""{"error":"{{error}}"}""", await reply.Content.ReadAsStringAsync());
    }

    /// <summary>As two header lines, which HttpClient cannot send.</summary>
    [Theory]
    [InlineData("application/x-www-form-urlencoded", "unsupported_grant_type")]
    [InlineData("text/plain", "invalid_request")]
    public async Task The_content_type_may_come_on_two_lines(string second, string error)
    {
        await using var app = await LiveApp.StartAsync();
        await using var tls = await StartRequestAsync(app, "POST /token HTTP/1.1\r\nHost: id.example\r\nConnection: close\r\nContent-Length: 12\r\n"
            + $"Content-Type: application/x-www-form-urlencoded\r\nContent-Type: {second}\r\n\r\ngrant_type=x");
        Assert.Contains($$"""{"error":"{{error}}"}""", await new StreamReader(tls).ReadToEndAsync());
    }

    [Fact]
    public async Task Refusals_are_logged()
    {
        await using var app = await LiveApp.StartAsync();
        using var http = app.Browser();
        await http.PostAsync("https://id.example/credential", null);
        Assert.Contains(app.Logs.From(LogLevel.Information), l => l.StartsWith("Refused a wallet's request with invalid_token."));

        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        var next = await wallet.PresentAsync(await LiveApp.PostAsync(http, "/ask?flow=SameDevice"), _ => false);
        Assert.Equal("Declined", await LiveApp.PostAsync(http, "/finish?code=" + next!.Split('=')[1]));
        Assert.Contains("A proof failed with Declined.", app.Logs.From(LogLevel.Information));
    }

    [Fact]
    public async Task Wallets_get_in_even_if_every_page_needs_a_sign_in()
    {
        await using var app = await LiveApp.StartAsync(b =>
        {
            b.Services.AddAuthentication("none").AddCookie("none");
            b.Services.AddAuthorizationBuilder().SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        }, a => { a.UseAuthentication(); a.UseAuthorization(); });
        using var http = app.Browser();
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("https://id.example/.well-known/openid-credential-issuer")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/bareproof/request/x")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await http.PostAsync("/ask?flow=SameDevice", null)).StatusCode);
    }

    [Fact]
    public async Task A_rate_limit_can_be_added()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.AddRateLimiter(o => o.AddFixedWindowLimiter("wallets", w => (w.PermitLimit, w.Window) = (2, TimeSpan.FromHours(1)))),
            a => a.UseRateLimiter(), onEndpoints: e => e.RequireRateLimiting("wallets"));
        using var http = app.Browser();
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++) statuses.Add((await http.PostAsync("https://id.example/nonce", null)).StatusCode);
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.ServiceUnavailable], statuses);
    }

    [Fact]
    public async Task Health_shows_what_is_ready_without_details()
    {
        await using (var app = await LiveApp.StartAsync())
        {
            using var http = app.Browser();
            Assert.Equal("bareproof-issuer: Healthy \nbareproof-verifier: Healthy ", await http.GetStringAsync("/health"));
        }
        foreach (var (change, issuer, verifier) in new (Action<IServiceCollection>, string, string)[]
        {
            (s => s.Replace(ServiceDescriptor.Singleton<ISecretSource>(new Broken())), "Unhealthy Not ready: SecretUnavailableException.", "Healthy "),
            (s => s.Replace(ServiceDescriptor.Singleton<Core.Trust.ITrustSource>(new Broken())), "Healthy ", "Unhealthy Not ready: TrustUnavailableException."),
            (s => s.Replace(ServiceDescriptor.Singleton<ITransactionStore>(new Broken())), "Unhealthy Not ready: TimeoutException.", "Unhealthy Not ready: TimeoutException."),
            (s => { s.RemoveAll<OpenIdIssuer>(); s.AddBareproofIssuer<Users>(new() { IssuerId = "https://id.example", Facts = [Core.Rules.Fact.AgeAtLeast(18)] }, _ => new Broken()); }, "Unhealthy Not ready: SigningKeyException.", "Healthy "),
            (s => { s.RemoveAll<OpenIdVerifier>(); s.AddBareproofVerifier(LiveApp.Site, _ => new Broken()); }, "Healthy ", "Unhealthy Not ready: SigningKeyException."),
        })
        {
            await using var app = await LiveApp.StartAsync(b => change(b.Services));
            using var http = app.Browser();
            using var reply = await http.GetAsync("/health");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, reply.StatusCode);
            Assert.Equal($"bareproof-issuer: {issuer}\nbareproof-verifier: {verifier}", await reply.Content.ReadAsStringAsync());
            Assert.DoesNotContain("private detail", app.Logs.All);
        }
    }

    [Fact]
    public async Task The_log_says_why_a_key_is_not_ready()
    {
        await using var app = await LiveApp.StartAsync(b =>
        {
            b.Services.RemoveAll<OpenIdIssuer>();
            b.Services.RemoveAll<OpenIdVerifier>();
            b.Services.AddBareproofIssuer<Users>(new() { IssuerId = "https://id.example", Facts = [Core.Rules.Fact.AgeAtLeast(18)] }, _ => new Broken());
            b.Services.AddBareproofVerifier(LiveApp.Site, _ => new Broken());
        });
        using var http = app.Browser();
        using var reply = await http.GetAsync("/health");
        foreach (var name in new[] { "bareproof-issuer", "bareproof-verifier" })
            Assert.Contains(app.Logs.From(LogLevel.Warning), l => l.StartsWith($"{name} is not ready. No certificate has started by this Monday."));
    }

    [Fact]
    public async Task Our_own_failures_are_logged_as_warnings()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.Replace(ServiceDescriptor.Singleton<ISecretSource>(new Broken())));
        using var http = app.Browser();
        await http.PostAsync("https://id.example/nonce", null);
        Assert.Contains("Refused a wallet's request with temporarily_unavailable. Something the issuer depends on failed with SecretUnavailableException.", app.Logs.From(LogLevel.Warning));
    }

    [Theory]
    [InlineData("Production", true)]
    [InlineData("Staging", true)]
    [InlineData("Development", false)]
    public async Task In_memory_storage_warns_outside_development(string environment, bool isWarned)
    {
        await using var app = await LiveApp.StartAsync(environment: environment);
        Assert.Equal(isWarned ? 2 : 0, app.Logs.From(LogLevel.Warning).Count(l => l.Contains("in-memory storage")));
    }

    [Fact]
    public async Task Other_storage_does_not_warn()
    {
        await using var app = await LiveApp.StartAsync(b => b.Services.Replace(ServiceDescriptor.Singleton<ITransactionStore>(new Broken())));
        Assert.DoesNotContain(app.Logs.From(LogLevel.Warning), l => l.Contains("in-memory storage"));
    }

    [Theory]
    [InlineData("Production", true, false, true)]
    [InlineData("Staging", true, false, true)]
    [InlineData("Development", true, false, false)]
    [InlineData("Production", true, true, false)]
    [InlineData("Production", false, false, false)] // Another trust source has no sequence to forget.
    public async Task A_trust_list_without_a_history_warns_outside_development(string environment, bool isList, bool hasHistory, bool isWarned)
    {
        await using var app = await LiveApp.StartAsync(b =>
        {
            if (!isList) return;
            b.Services.Replace(ServiceDescriptor.Singleton<Core.Trust.ITrustSource>(new Core.Trust.TrustListSource(
                new HttpClient(), new Uri("https://list.example/list.jwt"), "https://list.example", TestKeys.Issuer.PublicKey) { History = hasHistory ? new MemoryHistory() : null }));
        }, environment: environment);
        Assert.Equal(isWarned ? 1 : 0, app.Logs.From(LogLevel.Warning).Count(l => l.Contains("trust list has no History")));
    }

    [Fact]
    public async Task A_bad_setup_stops_the_app_from_starting()
    {
        await Assert.ThrowsAnyAsync<ArgumentException>(() => LiveApp.StartAsync(site: LiveApp.Site with { ResponseUriBase = "https://other.example/x" }));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LiveApp.StartAsync(b => b.Services.RemoveAll<ITransactionStore>()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LiveApp.StartAsync(b => b.Services.RemoveAll<ISecretSource>()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => LiveApp.StartAsync(b => b.Services.RemoveAll<Core.Trust.ITrustSource>()));
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>(() => services.AddBareproofIssuer<Users>(null!, _ => new Broken()));
        Assert.Throws<ArgumentNullException>(() => services.AddBareproofVerifier(LiveApp.Site, null!));
    }

    [Theory]
    [InlineData("https://shop.example/a%20b/%7Bc%7D")]
    [InlineData("https://shop.example")]
    public async Task Any_allowed_address_is_mapped(string address)
    {
        await using var app = await LiveApp.StartAsync(site: LiveApp.Site with { RequestUriBase = address + "/request", ResponseUriBase = address + "/response" });
        var wallet = app.Wallet();
        var offer = (await app.OfferAsync())!;
        await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1);
        using var browser = app.Browser();
        await wallet.PresentAsync(await LiveApp.PostAsync(browser, "/ask?flow=OtherDevice"), _ => true);
        Assert.Equal("None", await LiveApp.PostAsync(browser, "/finish"));

        // Ours says why in JSON. An address that is not ours has an empty reply.
        Assert.NotEmpty(await (await browser.GetAsync(address + "/request/x")).Content.ReadAsStringAsync());
        Assert.Empty(await (await browser.GetAsync("/a%20b/other/request/x")).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task The_cookie_is_random_locked_down_and_kept()
    {
        await using var app = await LiveApp.StartAsync();
        using var http = new HttpClient(new SocketsHttpHandlerWithoutCookies(app.Handler())) { BaseAddress = new("https://shop.example") };
        async Task<string?> AskAsync(string? cookie)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/ask?flow=SameDevice");
            if (cookie is not null) request.Headers.Add("Cookie", cookie);
            using var reply = await http.SendAsync(request);
            return reply.Headers.TryGetValues("Set-Cookie", out var values) ? values.Single() : null;
        }

        var first = (await AskAsync(null))!;
        Assert.Matches("^__Host-bareproof=[A-Za-z0-9_-]{43}; path=/; secure; samesite=lax; httponly$", first);
        Assert.NotEqual(first, await AskAsync(null));
        Assert.Null(await AskAsync(first.Split(';')[0]));
        foreach (var bad in new[] { "__Host-bareproof=", "__Host-bareproof=short", "bareproof=" + new string('a', 43) }) Assert.NotNull(await AskAsync(bad));
        Assert.Equal("NotAnswered", await LiveApp.PostAsync(http, "/finish"));
    }

    [Fact]
    public void Only_these_types_are_public()
    {
        Assert.Equal(["IssuerHosting", "IssuerSetup"], typeof(IssuerHosting).Assembly.GetExportedTypes().Select(t => t.Name));
        Assert.Equal(["BrowserProofs", "SiteSetup", "VerifierHosting"], typeof(VerifierHosting).Assembly.GetExportedTypes().Select(t => t.Name).Order());
    }

    /// <summary>Sends exactly this text, which HttpClient would not.</summary>
    private static async Task<SslStream> StartRequestAsync(LiveApp app, string text)
    {
        var socket = new TcpClient();
        await socket.ConnectAsync(IPAddress.Loopback, app.Port);
        var tls = new SslStream(socket.GetStream(), false, (_, _, _, _) => true);
        await tls.AuthenticateAsClientAsync("id.example");
        await tls.WriteAsync(Encoding.ASCII.GetBytes(text));
        return tls;
    }

    private static async Task<string> ReadStartAsync(SslStream connection)
    {
        var buffer = new byte[64];
        var length = await connection.ReadAtLeastAsync(buffer, 13).AsTask().WaitAsync(TimeSpan.FromSeconds(20));
        return Encoding.ASCII.GetString(buffer, 0, length);
    }

    /// <summary>The web server's own limit is off. It gives up only on a sender who averages under 240 bytes a second, so 1 MiB sent at once would buy over an hour.</summary>
    private static void UseOnlyOurTimeLimit(WebApplicationBuilder builder, FastClock clock)
    {
        builder.Services.AddSingleton<TimeProvider>(clock);
        builder.WebHost.ConfigureKestrel(k => k.Limits.MinRequestBodyDataRate = null);
    }

    /// <summary>Its timers go off 100 times too early, and are remembered.</summary>
    private sealed class FastClock : TimeProvider
    {
        public ConcurrentQueue<TimeSpan> Timers { get; } = [];

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Timers.Enqueue(dueTime);
            return base.CreateTimer(callback, state, dueTime > TimeSpan.Zero ? dueTime / 100 : dueTime, period);
        }
    }

    /// <summary>Changes the body of each request for credentials on its way, and remembers the last status.</summary>
    private sealed class ChangedCredentialRequests(HttpMessageHandler inner, Func<byte[], HttpContent> change, bool isChunked) : DelegatingHandler(inner)
    {
        public HttpStatusCode Status { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/credential") return await base.SendAsync(request, ct);
            var type = request.Content!.Headers.ContentType;
            request.Content = change(await request.Content.ReadAsByteArrayAsync(ct));
            request.Content.Headers.ContentType = type;
            if (isChunked) request.Headers.TransferEncodingChunked = true;
            var reply = await base.SendAsync(request, ct);
            Status = reply.StatusCode;
            return reply;
        }
    }

    /// <summary>Keeps the request for credentials instead of sending it.</summary>
    private sealed class CapturedCredentialRequest(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public string Head { get; private set; } = "";
        public string Body { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/credential") return await base.SendAsync(request, ct);
            Body = await request.Content!.ReadAsStringAsync(ct);
            var headers = request.Headers.Concat(request.Content.Headers).Where(h => h.Key != "Content-Length").Select(h => $"{h.Key}: {h.Value.Single()}\r\n");
            Head = $"POST /credential HTTP/1.1\r\nHost: id.example\r\nContent-Length: {Body.Length}\r\n{string.Concat(headers)}\r\n";
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }
    }

    private sealed class SocketsHttpHandlerWithoutCookies : DelegatingHandler
    {
        public SocketsHttpHandlerWithoutCookies(SocketsHttpHandler inner) : base(inner) => inner.UseCookies = false;
    }

    private sealed class Broken : ISecretSource, Core.Trust.ITrustSource, ITransactionStore, IKeyRing
    {
        ValueTask<IReadOnlyList<byte[]>> ISecretSource.GetAsync(string name, CancellationToken ct) => throw new SecretUnavailableException("private detail");
        ValueTask<Core.Trust.TrustSnapshot> Core.Trust.ITrustSource.GetAsync(CancellationToken ct) => throw new Core.Trust.TrustUnavailableException("private detail");
        ValueTask<KeySet> IKeyRing.GetAsync(CancellationToken ct) => ValueTask.FromResult(new KeySet([], []));
        public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) => throw new TimeoutException("private detail");
        public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default) => throw new TimeoutException();
        public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) => throw new TimeoutException();
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => throw new TimeoutException();
        public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default) => throw new TimeoutException();
    }
}
