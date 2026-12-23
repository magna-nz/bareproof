using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Testing;
using Bareproof.Verifier.AspNetCore;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Bareproof.AspNetCore.Tests.Support;

/// <summary>User records with a scoped lifetime, like a database context.</summary>
internal sealed class Users(ILogger<Users> logger) : IAttributeSource, IDisposable
{
    public static readonly ConcurrentDictionary<string, int> Disposed = [];
    private string? _user;

    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
    {
        logger.LogDebug("Asked.");
        _user = userId;
        return Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)));
    }

    public void Dispose()
    {
        if (_user is not null) Disposed.AddOrUpdate(_user, 1, (_, count) => count + 1);
    }
}

/// <summary>An issuer and a site in one real web server, over real TLS.</summary>
internal sealed class LiveApp : IAsyncDisposable
{
    public static readonly ProofPolicy Policy = ProofPolicy.Require(MdocClaim.AgeOver18);
    private static readonly X509Certificate2 Tls = MakeTls();

    public required WebApplication App { get; init; }
    public required int Port { get; init; }
    public required Logs Logs { get; init; }
    public required ITrustSource Trust { get; init; }

    public static async Task<LiveApp> StartAsync(Action<WebApplicationBuilder>? change = null, Action<WebApplication>? use = null, string environment = "Production",
        OpenIdVerifierOptions? site = null, Func<IEndpointConventionBuilder, object>? onEndpoints = null)
    {
        var now = DateTimeOffset.UtcNow;
        var monday = ValidityPeriod(now);
        var issuerKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var issuer = new CertifiedKey(issuerKey, await Certificates.CreateIssuerAsync(issuerKey, "Test", monday, monday.AddYears(1)));
        var siteKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var siteCertificate = new CertifiedKey(siteKey, await Certificates.CreateSiteAsync(siteKey, "shop.example", monday, monday.AddYears(1)));
        var trust = new StaticTrustSource(new([new Core.TrustedIssuer(new IssuerDescription("https://id.example", 2, [issuer.CertificateDer]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []));

        var (builder, logs) = CreateBuilder(environment);
        builder.Services.AddSingleton<ISecretSource>(new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["bareproof-nonce-keys"] = [RandomNumberGenerator.GetBytes(32)] }));
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        builder.Services.AddSingleton<ITrustSource>(trust);
        builder.Services.AddBareproofIssuer<Users>(new() { IssuerId = "https://id.example", Facts = [Fact.AgeAtLeast(18)] }, _ => new StaticKeyRing(issuer));
        builder.Services.AddBareproofVerifier(site ?? Site, _ => new StaticKeyRing(siteCertificate));
        builder.Services.AddHealthChecks().AddBareproofIssuer().AddBareproofVerifier();
        change?.Invoke(builder);

        var app = builder.Build();
        use?.Invoke(app);
        foreach (var endpoints in new[] { app.MapBareproofIssuer(), app.MapBareproofVerifier() }) onEndpoints?.Invoke(endpoints);
        app.MapHealthChecks("/health", new() { ResponseWriter = (c, report) => c.Response.WriteAsync(string.Join("\n", report.Entries.Select(e => $"{e.Key}: {e.Value.Status} {e.Value.Description}"))) });
        app.MapPost("/ask", async (HttpContext c, BrowserProofs proofs, string flow) => (await proofs.StartAsync(c, Policy, Enum.Parse<ProofFlow>(flow))).Link);
        app.MapPost("/finish", async (HttpContext c, BrowserProofs proofs, string? code) => (await proofs.FinishAsync(c, Policy, code)).Failure.ToString());
        return await ServeAsync(app, logs, trust);
    }

    public static (WebApplicationBuilder Builder, Logs Logs) CreateBuilder(string environment)
    {
        var logs = new Logs();
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = environment });
        builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(Tls)));
        builder.Logging.ClearProviders().AddProvider(logs).SetMinimumLevel(LogLevel.Trace);
        return (builder, logs);
    }

    public static async Task<LiveApp> ServeAsync(WebApplication app, Logs logs, ITrustSource trust)
    {
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return new LiveApp { App = app, Port = new Uri(address).Port, Logs = logs, Trust = trust };
    }

    public static OpenIdVerifierOptions Site => new()
    {
        Host = "shop.example", RequestUriBase = "https://shop.example/bareproof/request", ResponseUriBase = "https://shop.example/bareproof/response", ReturnUri = "https://shop.example/back",
    };

    /// <summary>Connects every host name to this server. Still checks the TLS certificate.</summary>
    public SocketsHttpHandler Handler() => new()
    {
        AllowAutoRedirect = false,
        ConnectCallback = async (_, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 && certificate!.GetCertHashString() == Tls.GetCertHashString(),
        },
    };

    /// <summary>A browser: it keeps cookies.</summary>
    public HttpClient Browser() => new(Handler()) { BaseAddress = new("https://shop.example") };

    public TestWallet Wallet() => new(Handler(), Trust);

    public Task<CredentialOffer?> OfferAsync(string user = "user") => App.Services.GetRequiredService<OpenIdIssuer>().CreateOfferAsync(user, "age_over_18");

    public static async Task<string> PostAsync(HttpClient client, string url)
    {
        using var reply = await client.PostAsync(url, null);
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        return await reply.Content.ReadAsStringAsync();
    }

    private static DateTimeOffset ValidityPeriod(DateTimeOffset now) => Core.Mdoc.ValidityPeriod.For(now, 2).ValidFrom;

    private static X509Certificate2 MakeTls()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("id.example");
        names.AddDnsName("shop.example");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null); // Windows needs it loaded this way.
    }

    public ValueTask DisposeAsync() => App.DisposeAsync();
}

internal sealed class Logs : ILoggerProvider, ILogger
{
    private readonly ConcurrentQueue<(LogLevel Level, string Text)> _lines = [];
    public IEnumerable<string> From(LogLevel level) => _lines.Where(l => l.Level == level).Select(l => l.Text);
    public string All => string.Join("\n", _lines.Select(l => l.Text));

    public ILogger CreateLogger(string categoryName) => this;
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
        _lines.Enqueue((logLevel, formatter(state, exception) + exception));
    public void Dispose() { }
}
