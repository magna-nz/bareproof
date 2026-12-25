using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Verifier.AspNetCore;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Bareproof.Interop;

/// <summary>Our own issuer and sites in real web servers, on free local ports.</summary>
internal static class WebServers
{
    private sealed class Users : IAttributeSource
    {
        public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) =>
            Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)).Set("member", true));
    }

    public static async Task<CertifiedKey> MakeIssuerKeyAsync()
    {
        var monday = Monday;
        var key = new SoftwareSigningKey(MlDsa.GenerateSeed());
        return new CertifiedKey(key, await Certificates.CreateIssuerAsync(key, "Interop issuer", monday, monday.AddYears(1)));
    }

    /// <param name="tls">Null for plain HTTP, behind a proxy.</param>
    public static Task<WebApplication> StartIssuerAsync(OpenIdIssuerOptions options, CertifiedKey keys, X509Certificate2? tls) => StartAsync(tls, b =>
    {
        b.Services.AddSingleton<ISecretSource>(new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["bareproof-nonce-keys"] = [RandomNumberGenerator.GetBytes(32)] }));
        b.Services.AddBareproofIssuer<Users>(options, _ => new StaticKeyRing(keys));
    }, app => app.MapBareproofIssuer());

    /// <param name="tls">Null for plain HTTP, behind a proxy.</param>
    public static async Task<WebApplication> StartSiteAsync(string host, X509Certificate2? tls, TrustSnapshot trust, bool encrypt)
    {
        var monday = Monday;
        var key = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var certified = new CertifiedKey(key, await Certificates.CreateSiteAsync(key, host, monday, monday.AddYears(1)));
        var options = new OpenIdVerifierOptions
        {
            Host = host, RequestUriBase = $"https://{host}/bareproof/request", ResponseUriBase = $"https://{host}/bareproof/response", ReturnUri = $"https://{host}/back", EncryptAnswers = encrypt,
        };
        return await StartAsync(tls, b =>
        {
            b.Services.AddSingleton<ITrustSource>(new StaticTrustSource(trust));
            b.Services.AddBareproofVerifier(options, _ => new StaticKeyRing(certified));
        }, app => app.MapBareproofVerifier());
    }

    public static int Port(WebApplication app) =>
        new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;

    public static X509Certificate2 MakeTls(params string[] hosts)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Bareproof interop", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var host in hosts) names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private static DateTimeOffset Monday => ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;

    private static async Task<WebApplication> StartAsync(X509Certificate2? tls, Action<WebApplicationBuilder> add, Action<WebApplication> map)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => { if (tls is not null) l.UseHttps(tls); }));
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        add(builder);
        var app = builder.Build();
        map(app);
        await app.StartAsync();
        return app;
    }
}
