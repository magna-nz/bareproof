using System.Diagnostics;
using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;
using Bareproof.Issuer.OpenId;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Bareproof.Interop;

/// <summary>The published Multipaz wallet against our own issuer and site, in real web servers over TLS.</summary>
/// <param name="phone">The program runs the wallet on a phone, where the app can also be killed half way.</param>
internal sealed class WalletRun(string program, string folder, bool phone)
{
    private const string IssuerHost = "id.example";
    private static readonly Fact Over18 = Fact.AgeAtLeast(18);
    private static readonly Fact Member = Fact.Define("member", 1, "example.club.facts.1", "Club member", Rule.IsTrue("member"));
    private static readonly ProofPolicy Age = ProofPolicy.Require(Over18.Claim);

    private readonly List<(string Name, bool Passed)> _results = [];
    private readonly Dictionary<string, int> _ports = [];
    private readonly string _tls = Path.Combine(folder, "tls.pem");

    public static async Task<int> RunAsync(string program, bool phone = false)
    {
        var folder = Directory.CreateTempSubdirectory("bareproof-interop-").FullName;
        try
        {
            return await new WalletRun(program, folder, phone).RunAsync();
        }
        finally
        {
            Directory.Delete(folder, recursive: true); // The wallet folders hold private keys.
        }
    }

    private async Task<int> RunAsync()
    {
        var issuerKeys = await WebServers.MakeIssuerKeyAsync();
        var trusted = new TrustSnapshot([new TrustedIssuer(new IssuerDescription($"https://{IssuerHost}", 2, [issuerKeys.CertificateDer]), new HashSet<MdocClaim> { Over18.Claim, Member.Claim })], []);
        using var tls = WebServers.MakeTls("id.example", "shop.example", "plain.example", "wary.example");
        await File.WriteAllTextAsync(_tls, tls.ExportCertificatePem());

        await using var issuerApp = await WebServers.StartIssuerAsync(new() { IssuerId = $"https://{IssuerHost}", Facts = [Over18, Member] }, issuerKeys, tls);
        await using var shopApp = await WebServers.StartSiteAsync("shop.example", tls, trusted, encrypt: true);
        await using var plainApp = await WebServers.StartSiteAsync("plain.example", tls, trusted, encrypt: false);
        await using var waryApp = await WebServers.StartSiteAsync("wary.example", tls, new TrustSnapshot([], []), encrypt: true);
        foreach (var (host, app) in new[] { (IssuerHost, issuerApp), ("shop.example", shopApp), ("plain.example", plainApp), ("wary.example", waryApp) }) _ports[host] = WebServers.Port(app);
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
                CheckRefused($"a second answer is refused, {name}, {flow}", await WalletAsync("present", link, "wallet"), "HTTP response 404");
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

        if (phone) await KillBeforeSendingAsync(shop);

        var waryLink = (await wary.CreateRequestAsync("s", Age, ProofFlow.SameDevice)).Link;
        var (waryReply, waryResult) = await PresentAsync(wary, "s", Age, waryLink);
        Check("a site that does not trust the issuer says no, but not to the wallet", waryResult.Failure == ProofFailure.UntrustedIssuer && IsOk(waryReply), waryReply, waryResult);

        await issuer.StopUserAsync("user");
        CheckRefused("a stopped user gets no refill", await WalletAsync("refill", null, "wallet"), "rejected by the issuer");

        var failed = _results.Count(r => !r.Passed);
        Console.WriteLine($"{_results.Count - failed} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }

    /// <summary>The app dies after it deletes the credential and before the answer leaves. The credential must stay gone.</summary>
    private async Task KillBeforeSendingAsync(OpenIdVerifier site)
    {
        static HashSet<string> Ids(JsonElement state) => [.. state.GetProperty("documents").EnumerateArray().Where(d => d.GetProperty("docType").GetString() == Over18.Claim.DocType).SelectMany(d => d.GetProperty("ids").EnumerateArray()).Select(id => id.GetString()!)];
        var before = Ids(await WalletAsync("state", null, "wallet"));
        var link = (await site.CreateRequestAsync("killed", Age, ProofFlow.SameDevice)).Link;
        CheckRefused("the app is killed before it sends", await WalletAsync("present", link, "wallet", "--single-use", "--die"), "killed");
        var after = Ids(await WalletAsync("state", null, "wallet"));
        Check("the credential it was about to send stays gone", after.Count == before.Count - 1 && after.IsSubsetOf(before), before.Count, after.Count);
        var (reply, result) = await PresentAsync(site, "killed", Age, link);
        Check("the same request can then be answered with another credential", result.IsValid, reply, result);
        var last = Ids(await WalletAsync("state", null, "wallet"));
        Check("which is then gone too", last.Count == after.Count - 1 && last.IsSubsetOf(after), after.Count, last.Count);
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
}
