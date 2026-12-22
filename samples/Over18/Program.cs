// Issuer, phone and shop in one process, with made-up data. In real use each runs on its own machine.
using System.Diagnostics;
using System.Security.Cryptography;
using Bareproof.Client;
using Bareproof.Core;
using Bareproof.Issuer;
using Bareproof.Verifier;

const string claim = "age_over_18", shopOrigin = "https://shop.example";
var folder = Directory.CreateTempSubdirectory("bareproof-demo-");
try
{
    // Issuer: its own database holds the private details. They never leave it.
    var alice = new { Name = "Alice Example", Born = new DateOnly(1990, 4, 12) };
    using var signingKey = SoftwareIssuerSigningKey.Generate(DateTimeOffset.UtcNow.AddYears(1));
    var issuer = new CredentialIssuer(new IssuerOptions { IssuerId = "https://id.example" }, [signingKey], new InMemorySingleUseStore());

    // Phone.
    var vault = new EncryptedFileVault(Path.Combine(folder.FullName, "vault.bin"), new DemoVaultKey());
    var phone = new CredentialClient(vault, vault);

    // Shop: trusts this issuer for this claim only.
    var shop = new CredentialVerifier(new VerifierOptions { Audience = shopOrigin },
        [new TrustedIssuer(issuer.PublicKeys, new HashSet<string> { claim })], new InMemorySingleUseStore());

    Console.WriteLine("1. Alice signs in to the issuer, which checks her age and gives her phone 10 credentials.");
    if (alice.Born.AddYears(18) > DateOnly.FromDateTime(DateTime.UtcNow)) throw new InvalidOperationException("Not over 18.");
    var timer = Stopwatch.StartNew();
    var challenge = await issuer.BeginAsync("alice-session", claim);
    await phone.EnrollAsync(issuer.PublicKeys, challenge, claim, 10, (request, ct) => issuer.CompleteAsync("alice-session", request, ct));
    Console.WriteLine($"   Stored encrypted: {await phone.CountAsync(claim)} credentials ({timer.ElapsedMilliseconds} ms)\n");

    Console.WriteLine("2. The shop asks for proof, and Alice agrees.");
    var ask = await shop.CreateRequestAsync("visit-1", claim);
    timer.Restart();
    var answer = await phone.PresentAsync(ask, shopOrigin, (consent, _) =>
    {
        Console.WriteLine($"   Phone shows: \"Share '{consent.Claim}' with {consent.Audience}?\" -> Yes");
        return Task.FromResult(true);
    });
    var presentMs = timer.ElapsedMilliseconds;
    timer.Restart();
    var result = await shop.VerifyAsync("visit-1", claim, answer);
    Console.WriteLine($"   Shop learns: {result.Claim} = {result.IsValid}, vouched for by {result.IssuerId}");
    Console.WriteLine($"   Response {answer.Length:N0} bytes, answered in {presentMs} ms, checked in {timer.ElapsedMilliseconds} ms\n");

    Console.WriteLine("3. Someone copies that response and sends it again.");
    Console.WriteLine($"   Shop says: {(await shop.VerifyAsync("visit-1", claim, answer)).Failure}\n");

    Console.WriteLine("4. A fake site passes the shop's request on to Alice.");
    try { await phone.PresentAsync(await shop.CreateRequestAsync("visit-2", claim), "https://evil.example", (_, _) => Task.FromResult(true)); }
    catch (RequestRejectedException e) { Console.WriteLine($"   Phone refuses: {e.Message}\n"); }

    Console.WriteLine($"Credentials left: {await phone.CountAsync(claim)}. The used one and its key are gone.");
}
finally { folder.Delete(recursive: true); }

/// <summary>Demo only. A real app keeps this key in the iOS Keychain or Android Keystore.</summary>
sealed class DemoVaultKey : IVaultKeyProvider
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    public Task CopyKeyAsync(Memory<byte> destination, CancellationToken ct = default) { _key.CopyTo(destination); return Task.CompletedTask; }
}
