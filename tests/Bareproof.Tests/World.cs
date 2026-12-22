using System.Security.Cryptography;
using Bareproof.Client;
using Bareproof.Core;
using Bareproof.Issuer;
using Bareproof.Verifier;

namespace Bareproof.Tests;

public sealed class FakeClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2027, 1, 10, 15, 30, 0, TimeSpan.Zero);
    public override DateTimeOffset GetUtcNow() => Now;
}

public sealed class FixedVaultKey(byte[] key) : IVaultKeyProvider
{
    public Task CopyKeyAsync(Memory<byte> destination, CancellationToken ct = default) { key.CopyTo(destination); return Task.CompletedTask; }
}

/// <summary>An issuer, a phone and a shop, sharing a clock.</summary>
public sealed class World : IDisposable
{
    public const string Claim = "age_over_18", Shop = "https://shop.example", IssuerId = "https://id.example";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "bareproof-" + Guid.NewGuid());

    public World()
    {
        SigningKey = SoftwareIssuerSigningKey.Generate(Clock.Now.AddYears(1));
        Issuer = NewIssuer(SigningKey);
        Vault = OpenVault(VaultKey);
        Client = new CredentialClient(Vault, Vault, Clock);
        Verifier = NewVerifier(Shop, Issuer.PublicKeys);
    }

    public FakeClock Clock { get; } = new();
    public byte[] VaultKey { get; } = RandomNumberGenerator.GetBytes(32);
    public string VaultPath => Path.Combine(_folder, "vault.bin");
    public SoftwareIssuerSigningKey SigningKey { get; }
    public CredentialIssuer Issuer { get; }
    public EncryptedFileVault Vault { get; }
    public CredentialClient Client { get; }
    public CredentialVerifier Verifier { get; }

    public CredentialIssuer NewIssuer(params IIssuerSigningKey[] keys) =>
        new(new IssuerOptions { IssuerId = IssuerId }, keys, new InMemorySingleUseStore(Clock), Clock);
    public CredentialVerifier NewVerifier(string audience, IssuerKeySet keys, params string[] claims) =>
        new(new VerifierOptions { Audience = audience }, [new TrustedIssuer(keys, new HashSet<string>(claims.Length == 0 ? [Claim] : claims))],
            new InMemorySingleUseStore(Clock), Clock);
    public EncryptedFileVault OpenVault(byte[] key) => new(VaultPath, new FixedVaultKey(key));

    public async Task EnrollAsync(int count = 3, CredentialIssuer? issuer = null, Func<byte[], byte[]>? tamper = null)
    {
        issuer ??= Issuer;
        var challenge = await issuer.BeginAsync("alice", Claim);
        await Client.EnrollAsync(issuer.PublicKeys, challenge, Claim, count, async (request, ct) =>
        {
            var reply = await issuer.CompleteAsync("alice", request, ct);
            return tamper is null ? reply : tamper(reply);
        });
    }

    public Task<byte[]> PresentAsync(byte[] request, string at = Shop) => Client.PresentAsync(request, at, (_, _) => Task.FromResult(true));

    public void Dispose()
    {
        SigningKey.Dispose();
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }
}
