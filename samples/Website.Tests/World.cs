using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Bareproof.Core;
using Bareproof.Core.Trust;
using Bareproof.Testing;
using Microsoft.AspNetCore.Builder;

namespace Website.Tests;

/// <summary>The bank, the shop, and a pretend wallet and browser that can reach them. Copy this into your own tests.</summary>
internal sealed class World : IAsyncDisposable
{
    private static readonly string TlsFile = Path.Combine(AppContext.BaseDirectory, "test-tls.pfx");
    private static readonly X509Certificate2 Tls = CreateCertificate("id.example", "shop.example");
    private readonly Dictionary<string, WebApplication> _apps = [];

    public required TestWallet Wallet { get; init; }

    /// <param name="more">More settings for both apps.</param>
    public static async Task<World> StartAsync(params string[] more)
    {
        var apps = new Dictionary<string, WebApplication>();
        var bank = await StartAsync(Bank.Build, "https://id.example", more);
        apps["id.example"] = bank;

        // The shop needs the bank's text, just as it would in real life.
        using var http = new HttpClient(Handler(apps));
        var text = await http.GetStringAsync("https://id.example/for-verifiers");
        apps["shop.example"] = await StartAsync(WineShop.Build, "https://shop.example", ["--Bareproof:Site:Issuers:ExampleBank", text, .. more]);

        var trust = new StaticTrustSource(new TrustSnapshot([new TrustedIssuer(IssuerDescription.Parse(text), new HashSet<MdocClaim> { MdocClaim.AgeOver18, BankFacts.LoyalCustomer.Claim })], []));
        var world = new World { Wallet = new TestWallet(Handler(apps), trust) };
        foreach (var (host, app) in apps) world._apps[host] = app;
        return world;
    }

    /// <summary>Shows redirects instead of following them. Keeps cookies, unless it is to act as many visitors.</summary>
    public HttpClient Browser(string address, bool keepCookies = true)
    {
        var handler = Handler(_apps);
        handler.UseCookies = keepCookies;
        return new HttpClient(handler) { BaseAddress = new Uri(address) };
    }

    /// <summary>What the user sees after signing in to the bank and pressing the button. No link if the bank cannot say yes.</summary>
    public async Task<(string? Link, string Code)> OfferAsync(string user, string fact = "age_over_18")
    {
        using var browser = Browser("https://id.example");
        using var signIn = await browser.GetAsync($"/sign-in/{user}");
        using var reply = await browser.PostAsync($"/offer/{fact}", null);
        var page = await reply.EnsureSuccessStatusCode().Content.ReadAsStringAsync();
        var link = Regex.Match(page, "href=\"([^\"]*)\"");
        return (link.Success ? WebUtility.HtmlDecode(link.Groups[1].Value) : null, Regex.Match(page, "<strong>([0-9]*)<").Groups[1].Value);
    }

    /// <summary>What the return page's script sends to the site.</summary>
    public static FormUrlEncodedContent Code(string? next) => new([new("code", next!.Split("#response_code=")[1])]);

    private static async Task<WebApplication> StartAsync(Func<string[], WebApplication> build, string address, params string[] more)
    {
        var app = build(["--environment", "Development", "--Address", address, "--urls", "https://127.0.0.1:0", "--Logging:LogLevel:Default", "Error",
            "--Kestrel:Certificates:Default:Path", TlsFile, .. more]);
        await app.StartAsync();
        return app;
    }

    /// <summary>Takes every host name to the right app on this computer. Still checks its certificate.</summary>
    private static SocketsHttpHandler Handler(IReadOnlyDictionary<string, WebApplication> apps) => new()
    {
        AllowAutoRedirect = false,
        MaxConnectionsPerServer = 20, // A small test machine cannot open hundreds at the same moment.
        ConnectCallback = async (connection, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, new Uri(apps[connection.DnsEndPoint.Host].Urls.Single()).Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, shown, _, errors) =>
                (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 && shown?.GetCertHashString() == Tls.GetCertHashString(),
        },
    };

    /// <summary>A throwaway one, so that the tests need no set-up.</summary>
    private static X509Certificate2 CreateCertificate(params string[] hosts)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var host in hosts) names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllBytes(TlsFile, certificate.Export(X509ContentType.Pfx));
        return X509CertificateLoader.LoadCertificate(certificate.RawData);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var app in _apps.Values) await app.DisposeAsync();
    }
}
