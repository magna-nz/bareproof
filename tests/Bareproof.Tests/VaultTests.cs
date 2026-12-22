using System.Security.Cryptography;
using System.Text;
using Bareproof.Client;
using Bareproof.Core;

namespace Bareproof.Tests;

public sealed class VaultTests : IDisposable
{
    private readonly World _w = new();
    public void Dispose() => _w.Dispose();
    private long Now => _w.Clock.Now.ToUnixTimeSeconds();

    [Fact]
    public async Task File_reveals_nothing_readable_and_is_private_to_the_user()
    {
        await _w.EnrollAsync(1);
        var file = File.ReadAllBytes(_w.VaultPath);
        var credential = (await _w.Vault.TakeAsync(World.Claim, [World.IssuerId], Now))!.Credential;
        Assert.Equal(-1, file.AsSpan().IndexOf(Encoding.ASCII.GetBytes(World.Claim)));
        Assert.Equal(-1, file.AsSpan().IndexOf(credential.DevicePublicKey.AsSpan(0, 16)));
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(_w.VaultPath));
    }

    [Fact]
    public async Task Wrong_key_and_tampering_are_detected()
    {
        await _w.EnrollAsync(1);
        await Assert.ThrowsAsync<VaultUnreadableException>(() => _w.OpenVault(RandomNumberGenerator.GetBytes(32)).CountAsync(World.Claim, Now));

        var original = File.ReadAllBytes(_w.VaultPath);
        foreach (var i in new[] { 0, 8, 20, 36, original.Length - 1 })
        {
            var bad = (byte[])original.Clone();
            bad[i] ^= 1;
            File.WriteAllBytes(_w.VaultPath, bad);
            await Assert.ThrowsAsync<VaultUnreadableException>(() => _w.Vault.CountAsync(World.Claim, Now));
        }
        File.WriteAllBytes(_w.VaultPath, original);
        Assert.Equal(1, await _w.Vault.CountAsync(World.Claim, Now));
    }

    [Fact]
    public async Task Survives_restart()
    {
        await _w.EnrollAsync(2);
        var reopened = _w.OpenVault(_w.VaultKey);
        var client = new CredentialClient(reopened, reopened, _w.Clock);
        var response = await client.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim), World.Shop, (_, _) => Task.FromResult(true));
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, response)).IsValid);
        Assert.Equal(1, await _w.Vault.CountAsync(World.Claim, Now));
    }

    [Fact]
    public async Task Two_open_vaults_never_hand_out_the_same_credential()
    {
        await _w.EnrollAsync(8);
        var vaults = new[] { _w.Vault, _w.OpenVault(_w.VaultKey) };
        var taken = await Task.WhenAll(Enumerable.Range(0, 12).Select(i => Task.Run(() => vaults[i % 2].TakeAsync(World.Claim, [World.IssuerId], Now))));
        var handles = taken.Where(t => t is not null).Select(t => t!.KeyHandle).ToArray();
        Assert.Equal(8, handles.Length);
        Assert.Equal(8, handles.Distinct().Count());
    }

    [Fact]
    public async Task Used_key_is_destroyed()
    {
        await _w.EnrollAsync(1);
        var handle = await HandleOfOnlyCredential();
        await _w.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
        await Assert.ThrowsAsync<InvalidOperationException>(() => _w.Vault.SignAsync(handle, [1], SignaturePurpose.Presentation));
    }

    [Fact]
    public async Task Expired_credentials_and_their_keys_are_removed()
    {
        await _w.EnrollAsync(1);
        var handle = await HandleOfOnlyCredential();
        _w.Clock.Now += TimeSpan.FromDays(16);
        await _w.Client.RemoveExpiredAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => _w.Vault.SignAsync(handle, [1], SignaturePurpose.Presentation));
    }

    private async Task<string> HandleOfOnlyCredential() => Assert.Single(await _w.Vault.GetExpiredAsync(long.MaxValue));
}
