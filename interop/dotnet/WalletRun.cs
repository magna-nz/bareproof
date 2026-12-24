using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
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

/// <summary>The published Multipaz wallet against our own issuer and site, in real web servers over TLS.</summary>
internal sealed class WalletRun(string program, string folder)
{
    private const string IssuerHost = "id.example";
    private static readonly Fact Over18 = Fact.AgeAtLeast(18);
    private static readonly Fact Member = Fact.Define("member", 1, "example.club.facts.1", "Club member", Rule.IsTrue("member"));
    private static readonly ProofPolicy Age = ProofPolicy.Require(Over18.Claim);

    private readonly List<(string Name, bool Passed)> _results = [];
    private readonly Dictionary<string, int> _ports = [];
    private readonly string _tls = Path.Combine(folder, "tls.pem");

    private sealed class Users : IAttributeSource
    {
        public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) =>
            Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)).Set("member", true));
    }

    public static async Task<int> RunAsync(string program)
    {
        var folder = Directory.CreateTempSubdirectory("bareproof-interop-").FullName;
        try
        {
            return await new WalletRun(program, folder).RunAsync();
        }
        finally
        {
            Directory.Delete(folder, recursive: true); // The wallet folders hold private keys.
        }
    }

    private async Task<int> RunAsync()
    {
        var monday = ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;
        var issuerKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var issuerKeys = new CertifiedKey(issuerKey, await Certificates.CreateIssuerAsync(issuerKey, "Interop issuer", monday, monday.AddYears(1)));
        var trusted = new TrustSnapshot([new TrustedIssuer(new IssuerDescription($"https://{IssuerHost}", 2, [issuerKeys.CertificateDer]), new HashSet<MdocClaim> { Over18.Claim, Member.Claim })], []);
        using var tls = MakeTls("id.example", "shop.example", "plain.example", "wary.example");
        await File.WriteAllTextAsync(_tls, tls.ExportCertificatePem());

        await using var issuerApp = await StartAsync(IssuerHost, tls, b =>
        {
            b.Services.AddSingleton<ISecretSource>(new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["bareproof-nonce-keys"] = [RandomNumberGenerator.GetBytes(32)] }));
            b.Services.AddBareproofIssuer<Users>(new() { IssuerId = $"https://{IssuerHost}", Facts = [Over18, Member] }, _ => new StaticKeyRing(issuerKeys));
        }, app => app.MapBareproofIssuer());
        await using var shopApp = await StartSiteAsync("shop.example", tls, trusted, encrypt: true);
        await using var plainApp = await StartSiteAsync("plain.example", tls, trusted, encrypt: false);
        await using var waryApp = await StartSiteAsync("wary.example", tls, new TrustSnapshot([], []), encrypt: true);
        var issuer = issuerApp.Services.GetRequiredService<OpenIdIssuer>();
        OpenIdVerifier Site(WebApplication app) => app.Services.GetRequiredService<OpenIdVerifier>();
        var (shop, plain, wary) = (Site(shopApp), Site(plainApp), Site(waryApp));

        var wrong = (await issuer.CreateOfferAsync("user", Over18.Id))!;
        CheckRefused("a wrong transaction code is refused", await WalletAsync("collect", wrong.Link, "wallet-wrong", "--tx-code", wrong.TransactionCode == "00000000" ? "11111111" : "00000000"), "invalid_grant");

        var offer = (await issuer.CreateOfferAsync("user", Over18.Id))!;
        var collected = await WalletAsync("collect", offer.Link, "wallet", "--tx-code", offer.TransactionCode!);
        Check("collects a batch of ML-DSA-65 credentials", IsOk(collected) && collected.GetProperty("credentialCount").GetInt32() == 5 && collected.GetProperty("deviceKeyAlgorithms").ToString().Contains("65"), collected);
        CheckRefused("a used offer is refused", await WalletAsync("collect", offer.Link, "wallet-again", "--tx-code", offer.TransactionCode!), "invalid_grant");

        foreach (var (name, site) in new[] { ("encrypted", shop), ("unencrypted", plain) })
        {
            foreach (var flow in Enum.GetValues<ProofFlow>())
            {
                var session = $"{name}-{flow}";
                var link = (await site.CreateRequestAsync(session, Age, flow)).Link;
                var (reply, result) = await PresentAsync(site, session, Age, link);
                Check($"proves over 18, {name}, {flow}", result.IsValid && result.Facts.Single() == new ProvedFact(Over18.Claim, $"https://{IssuerHost}") && result.RelayProtected == (flow == ProofFlow.SameDevice), reply, result);
                CheckRefused($"a second answer is refused, {name}, {flow}", await WalletAsync("present", link, "wallet"), "404 Not Found");
            }
        }

        var refill = await WalletAsync("refill", null, "wallet");
        Check("refills the four that were used and deleted, without a new offer", IsOk(refill) && refill.GetProperty("fetched").GetInt32() == 4, refill);

        var memberOffer = (await issuer.CreateOfferAsync("user", Member.Id, requireTransactionCode: false))!;
        Check("collects a custom fact, without a transaction code", IsOk(await WalletAsync("collect", memberOffer.Link, "wallet")));
        var both = ProofPolicy.AllOf(Over18.Claim, Member.Claim);
        foreach (var (name, policy, count) in new[] { ("two facts together", both, 2), ("one of two choices", ProofPolicy.AnyOf(ProofPolicy.Require(new MdocClaim("example.other.1", "example.other.1", "other_v1")), ProofPolicy.Require(Member.Claim)), 1) })
        {
            var link = (await shop.CreateRequestAsync(name, policy, ProofFlow.SameDevice)).Link;
            var (reply, result) = await PresentAsync(shop, name, policy, link);
            Check($"proves {name}", result.IsValid && result.Facts.Count == count, reply, result);
        }

        var waryLink = (await wary.CreateRequestAsync("s", Age, ProofFlow.SameDevice)).Link;
        var (waryReply, waryResult) = await PresentAsync(wary, "s", Age, waryLink);
        Check("a site that does not trust the issuer says no, but not to the wallet", waryResult.Failure == ProofFailure.UntrustedIssuer && IsOk(waryReply), waryReply, waryResult);

        await issuer.StopUserAsync("user");
        CheckRefused("a stopped user gets no refill", await WalletAsync("refill", null, "wallet"), "rejected by the issuer");

        var failed = _results.Count(r => !r.Passed);
        Console.WriteLine($"{_results.Count - failed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }

    private async Task<(JsonElement Reply, ProofResult Result)> PresentAsync(OpenIdVerifier site, string session, ProofPolicy policy, string link)
    {
        var reply = await WalletAsync("present", link, "wallet", "--single-use");
        var redirect = reply.TryGetProperty("redirect_uri", out var uri) ? uri.GetString() : null;
        return (reply, await site.CompleteAsync(session, policy, redirect?.Split("#response_code=")[^1]));
    }

    private void Check(string name, bool passed, params object[] details)
    {
        _results.Add((name, passed));
        Console.WriteLine($"{(passed ? "pass" : "FAIL")}  {name}");
        if (!passed) foreach (var detail in details) Console.WriteLine($"      {detail}");
    }

    private void CheckRefused(string name, JsonElement reply, string reason) =>
        Check(name, !IsOk(reply) && reply.GetProperty("error").GetString()!.Contains(reason), reply);

    private static bool IsOk(JsonElement reply) => reply.GetProperty("ok").GetBoolean();

    private async Task<JsonElement> WalletAsync(string command, string? link, string wallet, params string[] more)
    {
        // The start script needs a shell on Windows, so this runs on Linux and macOS.
        var start = new ProcessStartInfo(program) { RedirectStandardOutput = true, RedirectStandardError = true };
        string?[] arguments = [command, link, Path.Combine(folder, wallet), .. more, "--ca", _tls];
        foreach (var argument in arguments.OfType<string>()) start.ArgumentList.Add(argument);
        foreach (var (host, port) in _ports) { start.ArgumentList.Add("--connect"); start.ArgumentList.Add($"{host}={port}"); }
        using var process = Process.Start(start)!;
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"Multipaz's '{command}' did not finish.");
        }
        return (await output).Trim() is { Length: > 0 } line ? JsonElement.Parse(line) : throw new InvalidOperationException($"No reply from Multipaz. {await errors}");
    }

    private async Task<WebApplication> StartSiteAsync(string host, X509Certificate2 tls, TrustSnapshot trust, bool encrypt)
    {
        var monday = ValidityPeriod.For(DateTimeOffset.UtcNow, 2).ValidFrom;
        var key = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var certified = new CertifiedKey(key, await Certificates.CreateSiteAsync(key, host, monday, monday.AddYears(1)));
        var options = new OpenIdVerifierOptions
        {
            Host = host, RequestUriBase = $"https://{host}/bareproof/request", ResponseUriBase = $"https://{host}/bareproof/response", ReturnUri = $"https://{host}/back", EncryptAnswers = encrypt,
        };
        return await StartAsync(host, tls, b =>
        {
            b.Services.AddSingleton<ITrustSource>(new StaticTrustSource(trust));
            b.Services.AddBareproofVerifier(options, _ => new StaticKeyRing(certified));
        }, app => app.MapBareproofVerifier());
    }

    private async Task<WebApplication> StartAsync(string host, X509Certificate2 tls, Action<WebApplicationBuilder> add, Action<WebApplication> map)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration().ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(tls)));
        builder.Services.AddSingleton<ITransactionStore>(new InMemoryTransactionStore());
        add(builder);
        var app = builder.Build();
        map(app);
        await app.StartAsync();
        _ports[host] = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;
        return app;
    }

    private static X509Certificate2 MakeTls(params string[] hosts)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Bareproof interop", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var host in hosts) names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }
}
