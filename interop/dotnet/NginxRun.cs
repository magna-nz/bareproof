using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Bareproof.Core;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.OpenId;
using Bareproof.Testing;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Bareproof.Interop;

/// <summary>The test wallet against our own issuer and site, behind a real nginx in Docker. See interop/nginx/README.md.</summary>
internal sealed class NginxRun(string configs, string image, string folder)
{
    private const string IssuerHost = "id.example", SiteHost = "shop.example", LogDetails = "error_log /var/log/nginx/error.log info;\n";
    private const int LargestBatch = 100;
    private static readonly Fact Over18 = Fact.AgeAtLeast(18);
    private static readonly ProofPolicy Age = ProofPolicy.Require(Over18.Claim);
    private static readonly Version[] Versions = [HttpVersion.Version11, HttpVersion.Version20];

    private int _passed, _failed;
    private X509Certificate2 _tls = null!;
    private WebApplication _issuer = null!, _site = null!;
    private StaticTrustSource _trust = null!;

    /// <summary>One request as the wallet sent it, and what came back. The status is 0 if the connection was closed.</summary>
    private sealed record Exchange(string Path, Version Version, int Status, int DpopBytes, long BodyBytes, byte[] Reply);

    private sealed class Nginx(string name)
    {
        public string Name => name;
        public string Container { get; } = $"bareproof-nginx-{name}-{Guid.NewGuid():N}";
        public int Port { get; set; }
        public Task<string> LogsAsync() => DockerAsync("logs", Container);
    }

    public static async Task<int> RunAsync(string configs, string image)
    {
        var folder = Directory.CreateTempSubdirectory("bareproof-nginx-").FullName;
        try
        {
            return await new NginxRun(configs, image, folder).RunAsync();
        }
        finally
        {
            Directory.Delete(folder, recursive: true); // It holds the TLS key.
        }
    }

    private async Task<int> RunAsync()
    {
        var keys = await WebServers.MakeIssuerKeyAsync();
        var trusted = new TrustSnapshot([new TrustedIssuer(new IssuerDescription($"https://{IssuerHost}", 2, [keys.CertificateDer]), new HashSet<MdocClaim> { Over18.Claim })], []);
        _trust = new StaticTrustSource(trusted);
        using (_tls = WebServers.MakeTls(IssuerHost, SiteHost))
        await using (_issuer = await WebServers.StartIssuerAsync(new() { IssuerId = $"https://{IssuerHost}", Facts = [Over18], MaxBatchSize = LargestBatch }, keys, tls: null))
        await using (_site = await WebServers.StartSiteAsync(SiteHost, tls: null, trusted, encrypt: true))
        {
            await File.WriteAllTextAsync(Path.Combine(folder, "tls.pem"), _tls.ExportCertificatePem());
            await File.WriteAllTextAsync(Path.Combine(folder, "tls.key"), _tls.GetECDsaPrivateKey()!.ExportPkcs8PrivateKeyPem());
            Console.WriteLine((await DockerAsync("run", "--rm", "--entrypoint", "nginx", image, "-v")).Trim());

            var servers = await File.ReadAllTextAsync(Path.Combine(configs, "servers.conf"));
            var setting = await File.ReadAllTextAsync(Path.Combine(configs, "bareproof-headers.conf"));
            var inMemory = await File.ReadAllTextAsync(Path.Combine(configs, "no-temporary-files.conf"));
            Nginx[] all = [new("default"), new("recommended"), new("in-memory")];
            try
            {
                await Task.WhenAll(StartAsync(all[0], LogDetails + servers), StartAsync(all[1], LogDetails + setting + servers), StartAsync(all[2], LogDetails + setting + inMemory + servers));
                await Task.WhenAll(DefaultFailsAsync(all[0]), RecommendedWorksAsync(all[1], all[0]));
                await TemporaryFilesAsync(all[1], all[2]);
            }
            finally
            {
                await Task.WhenAll(all.Select(n => DockerAsync("rm", "--force", "--volumes", n.Container)));
            }
        }
        Console.WriteLine($"{_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }

    private async Task DefaultFailsAsync(Nginx nginx)
    {
        foreach (var version in Versions)
        {
            // Over HTTP/2 nginx closes the connection instead of sending a status.
            var (status, reason) = version == HttpVersion.Version11
                ? (400, "client sent too long header line: \"DPoP: ") : (0, "client sent too large header field while processing HTTP/2 connection");
            var (exchanges, error) = await CollectAsync(nginx, version, 1);
            var line = await FindAsync(nginx, reason);
            Check($"nginx's default settings refuse a request for credentials, HTTP/{version}",
                exchanges[^1].Path == "/credential" && exchanges[^1].Status == status && exchanges[^2].Status == 200 && line is not null, Describe(exchanges), error, await nginx.LogsAsync());
            Console.WriteLine($"      {error}\n      {line}");
        }
    }

    private async Task RecommendedWorksAsync(Nginx nginx, Nginx withDefaults)
    {
        foreach (var version in Versions)
        {
            var wallet = Wallet(nginx, withDefaults, version, out var exchanges);
            var collected = await TryAsync(async () => Assert(20, await wallet.CollectAsync(await OfferAsync($"user {version}"), null, 20)));
            Check($"collects 20 credentials, HTTP/{version}", collected is null && exchanges.All(e => e.Version == version), Describe(exchanges), collected, await nginx.LogsAsync());

            // The site is behind nginx's default settings here, because only an issuer needs the setting.
            exchanges.Clear();
            var site = _site.Services.GetRequiredService<OpenIdVerifier>();
            var session = $"session {version}";
            var proved = await TryAsync(async () =>
            {
                var next = await wallet.PresentAsync((await site.CreateRequestAsync(session, Age, ProofFlow.SameDevice)).Link, _ => true);
                Assert(true, (await site.CompleteAsync(session, Age, next?.Split("#response_code=")[^1])).IsValid);
            });
            Check($"proves over 18 to a site behind nginx's default settings, HTTP/{version}", proved is null && exchanges.Count == 2, Describe(exchanges), proved, await withDefaults.LogsAsync());

            // Only what passed through nginx counts here. The wallet has a limit of its own on the size of a reply.
            var (large, error) = await CollectAsync(nginx, version, LargestBatch);
            Check($"passes on the largest batch, {LargestBatch}, HTTP/{version}", large[^1] is { Path: "/credential", Status: 200 } last && Count(last.Reply) == LargestBatch, Describe(large), error, await nginx.LogsAsync());
            Console.WriteLine($"      {Describe(large[^1..])}");
        }
    }

    /// <summary>With the optional settings, nginx keeps bodies in memory. Without them it does not, which shows that the check works.</summary>
    private async Task TemporaryFilesAsync(Nginx recommended, Nginx inMemory)
    {
        const string request = "a client request body is buffered to a temporary file", reply = "an upstream response is buffered to a temporary file";
        foreach (var version in Versions)
        {
            await Task.WhenAll(new[] { recommended, inMemory }.Select(async nginx =>
            {
                var wallet = Wallet(nginx, nginx, version, out _);
                var site = _site.Services.GetRequiredService<OpenIdVerifier>();
                var proved = await TryAsync(async () =>
                {
                    await wallet.CollectAsync(await OfferAsync(Guid.NewGuid().ToString()), null, 1);
                    await wallet.PresentAsync((await site.CreateRequestAsync(nginx.Name, Age, ProofFlow.SameDevice)).Link, _ => true);
                });
                // nginx writes a reply to a file only when the wallet reads it more slowly than the issuer sends it.
                var (large, error) = await CollectAsync(nginx, version, LargestBatch, TimeSpan.FromSeconds(1));
                Check($"passes on answers and slow replies, {nginx.Name}, HTTP/{version}", proved is null && large[^1] is { Path: "/credential", Status: 200 } last && Count(last.Reply) == LargestBatch, proved, Describe(large), error);
            }));
        }
        Check("nginx uses temporary files for requests and replies by default", await FindAsync(recommended, request) is not null && await FindAsync(recommended, reply) is not null, await recommended.LogsAsync());
        await Task.Delay(1000); // For any late line.
        var log = await inMemory.LogsAsync();
        Check("nginx uses none with the optional settings", log.Contains("POST /credential HTTP/2.0\" 200") && !log.Contains("temporary file"), log);
    }

    /// <summary>The first line of the log with this text. Docker may pass a line on a moment late.</summary>
    private static async Task<string?> FindAsync(Nginx nginx, string text)
    {
        for (var tries = 0; tries < 25; tries++)
        {
            if ((await nginx.LogsAsync()).Split('\n').FirstOrDefault(l => l.Contains(text)) is { } line) return Regex.Replace(line, "(?<=eyJ.{20})[A-Za-z0-9_.-]+", "[...]");
            await Task.Delay(200);
        }
        return null;
    }

    private static void Assert<T>(T expected, T actual)
    {
        if (!Equals(expected, actual)) throw new InvalidOperationException($"Expected {expected}, not {actual}.");
    }

    private static async Task<string?> TryAsync(Func<Task> run)
    {
        try
        {
            await run();
            return null;
        }
        catch (Exception e) when (e is WalletRefusedException or HttpRequestException or InvalidOperationException)
        {
            return e.Message;
        }
    }

    private async Task<(List<Exchange> Exchanges, string? Error)> CollectAsync(Nginx nginx, Version version, int count, TimeSpan pause = default)
    {
        var wallet = Wallet(nginx, nginx, version, out var exchanges, pause);
        return (exchanges, await TryAsync(async () => await wallet.CollectAsync(await OfferAsync(Guid.NewGuid().ToString()), null, count)));
    }

    private async Task<string> OfferAsync(string user) =>
        (await _issuer.Services.GetRequiredService<OpenIdIssuer>().CreateOfferAsync(user, Over18.Id, requireTransactionCode: false))!.Link;

    private static int Count(byte[] reply) => JsonElement.Parse(reply).GetProperty("credentials").GetArrayLength();

    private static string Describe(IEnumerable<Exchange> exchanges) =>
        string.Join("\n", exchanges.Select(e => $"{e.Path}: HTTP/{e.Version} {e.Status}, DPoP {e.DpopBytes:N0} bytes, body {e.BodyBytes:N0}, reply {e.Reply.Length:N0}"));

    private void Check(string name, bool passed, params string?[] details)
    {
        Interlocked.Increment(ref passed ? ref _passed : ref _failed);
        Console.WriteLine($"{(passed ? "pass" : "FAIL")}  {name}");
        if (!passed) foreach (var detail in details.OfType<string>()) Console.WriteLine("      " + detail.ReplaceLineEndings("\n      "));
    }

    private TestWallet Wallet(Nginx issuer, Nginx site, Version version, out List<Exchange> exchanges, TimeSpan pause = default)
    {
        exchanges = [];
        return new TestWallet(new Recorder(Handler(host => host == IssuerHost ? issuer.Port : site.Port), version, exchanges, pause), _trust);
    }

    /// <summary>Connects every host name to this computer. Still checks the TLS certificate.</summary>
    private SocketsHttpHandler Handler(Func<string, int> port) => new()
    {
        AllowAutoRedirect = false,
        ConnectCallback = async (context, ct) =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, port(context.DnsEndPoint.Host), ct);
            return new NetworkStream(socket, ownsSocket: true);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 && certificate!.GetCertHashString() == _tls.GetCertHashString(),
        },
    };

    private sealed class Recorder(HttpMessageHandler inner, Version version, List<Exchange> exchanges, TimeSpan pause) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            (request.Version, request.VersionPolicy) = (version, HttpVersionPolicy.RequestVersionExact);
            var (dpop, body) = (request.Headers.TryGetValues("DPoP", out var values) ? values.Single().Length : 0, request.Content?.Headers.ContentLength ?? 0);
            HttpResponseMessage reply;
            try
            {
                reply = await base.SendAsync(request, ct);
            }
            catch (HttpRequestException)
            {
                exchanges.Add(new Exchange(request.RequestUri!.AbsolutePath, version, 0, dpop, body, []));
                throw;
            }
            if (request.RequestUri!.AbsolutePath == "/credential") await Task.Delay(pause, ct);
            await reply.Content.LoadIntoBufferAsync(ct);
            exchanges.Add(new Exchange(request.RequestUri!.AbsolutePath, reply.Version, (int)reply.StatusCode, dpop, body, await reply.Content.ReadAsByteArrayAsync(ct)));
            return reply;
        }
    }

    /// <summary>Runs nginx with the image's own configuration, and ours in its conf.d folder.</summary>
    private async Task StartAsync(Nginx nginx, string config)
    {
        // On Linux nginx shares the machine's network. Elsewhere Docker runs in a virtual machine, so a port is published.
        var isLinux = OperatingSystem.IsLinux();
        var host = isLinux ? "127.0.0.1" : "host.docker.internal";
        if (isLinux) nginx.Port = FreePort();
        var conf = Directory.CreateDirectory(Path.Combine(folder, nginx.Name)).FullName;
        await File.WriteAllTextAsync(Path.Combine(conf, "bareproof.conf"), config
            .Replace("LISTEN", isLinux ? $"127.0.0.1:{nginx.Port}" : "443").Replace("ISSUER", $"{host}:{WebServers.Port(_issuer)}").Replace("SITE", $"{host}:{WebServers.Port(_site)}"));
        string[] network = isLinux ? ["--network", "host"] : ["--publish", "127.0.0.1::443"];
        await DockerAsync(["run", "--detach", "--name", nginx.Container, .. network, "--volume", $"{conf}:/etc/nginx/conf.d:ro",
            "--volume", $"{folder}/tls.pem:/etc/bareproof/tls.pem:ro", "--volume", $"{folder}/tls.key:/etc/bareproof/tls.key:ro", image]);
        if (!isLinux) nginx.Port = int.Parse((await DockerAsync("port", nginx.Container, "443")).Trim().Split(':')[^1]);

        using var http = new HttpClient(Handler(_ => nginx.Port));
        for (var tries = 0; ; tries++)
        {
            try
            {
                using var reply = await http.GetAsync($"https://{IssuerHost}/.well-known/openid-credential-issuer");
                if (reply.IsSuccessStatusCode) return;
            }
            catch (HttpRequestException) { }
            if (tries == 100) throw new TimeoutException($"nginx did not start. {await nginx.LogsAsync()}");
            await Task.Delay(200);
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task<string> DockerAsync(params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("docker", arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var (output, errors) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        await process.WaitForExitAsync();
        var text = await output + await errors;
        return process.ExitCode == 0 || arguments[0] == "rm" ? text : throw new InvalidOperationException($"docker {arguments[0]} failed. {text}");
    }
}
