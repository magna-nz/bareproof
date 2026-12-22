using System.Reflection;
using System.Security.Cryptography;
using Bareproof.Client;
using Bareproof.Core;
using Bareproof.Issuer;
using Bareproof.Verifier;

namespace Bareproof.Tests;

/// <summary>One or more tests for each defect found in the December 2026 review (M = medium, L = low).</summary>
public sealed class RegressionTests : IDisposable
{
    private readonly World _w = new();
    public void Dispose() => _w.Dispose();

    private CredentialVerifier Shop(string audience, ISingleUseStore store) => new(new VerifierOptions { Audience = audience },
        [new TrustedIssuer(_w.Issuer.PublicKeys, new HashSet<string> { World.Claim })], store, _w.Clock);

    [Fact]
    public async Task M1_answer_to_a_weaker_question_is_rejected()
    {
        await _w.EnrollAsync(1);
        var shop = _w.NewVerifier(World.Shop, _w.Issuer.PublicKeys, World.Claim, "age_over_21");
        var weaker = await shop.CreateRequestAsync("visit", World.Claim);
        await shop.CreateRequestAsync("visit", "age_over_21");
        Assert.Equal(VerificationFailure.WrongClaim, (await shop.VerifyAsync("visit", "age_over_21", await _w.PresentAsync(weaker))).Failure);
    }

    [Fact]
    public async Task M1_answer_must_be_to_a_request_for_the_required_claim_even_if_the_credential_has_it()
    {
        // The user agreed to share something else, so a modified client's answer does not count.
        await _w.EnrollAsync(1);
        var shop = _w.NewVerifier(World.Shop, _w.Issuer.PublicKeys, World.Claim, "library_member");
        var request = PresentationRequest.Decode(await shop.CreateRequestAsync("visit", "library_member"));
        var stored = (await _w.Vault.TakeAsync(World.Claim, [World.IssuerId], 0))!;
        var signature = await _w.Vault.SignAsync(stored.KeyHandle, request.TranscriptFor(stored.Credential), SignaturePurpose.Presentation);
        var answer = new PresentationResponse(request.Nonce, stored.Credential, signature).Encode();
        Assert.Equal(VerificationFailure.WrongClaim, (await shop.VerifyAsync("visit", World.Claim, answer)).Failure);
    }

    [Fact]
    public async Task M2_sites_sharing_a_store_do_not_accept_each_others_answers()
    {
        await _w.EnrollAsync(1);
        var store = new InMemorySingleUseStore(_w.Clock);
        var (a, b) = (Shop("https://a.example", store), Shop("https://b.example", store));
        var answer = await _w.PresentAsync(await a.CreateRequestAsync("sso", World.Claim), "https://a.example");
        Assert.False((await b.VerifyAsync("sso", World.Claim, answer)).IsValid);
        Assert.True((await a.VerifyAsync("sso", World.Claim, answer)).IsValid); // and b did not use it up
    }

    /// <summary>A badly written store that ignores the key.</summary>
    private sealed class CarelessStore : ISingleUseStore
    {
        private byte[]? _value;
        public Task PutAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, CancellationToken ct = default) { _value = value; return Task.CompletedTask; }
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => Task.FromResult(_value);
    }

    [Fact]
    public async Task M2_audience_is_checked_even_if_the_store_mixes_sites_up()
    {
        await _w.EnrollAsync(1);
        var store = new CarelessStore();
        var answer = await _w.PresentAsync(await Shop("https://a.example", store).CreateRequestAsync("sso", World.Claim), "https://a.example");
        Assert.False((await Shop("https://b.example", store).VerifyAsync("sso", World.Claim, answer)).IsValid);
    }

    [Fact]
    public async Task M2_issuer_and_verifier_can_share_a_store()
    {
        await _w.EnrollAsync(1);
        var store = new InMemorySingleUseStore(_w.Clock);
        var issuer = new CredentialIssuer(new IssuerOptions { IssuerId = World.IssuerId }, [_w.SigningKey], store, _w.Clock);
        var shop = Shop(World.Shop, store);
        var good = PresentationResponse.Decode(await _w.PresentAsync(await shop.CreateRequestAsync("visit", World.Claim)));
        var issuance = IssuanceChallenge.Decode(await issuer.BeginAsync("visit", World.Claim));
        Assert.Equal(VerificationFailure.UnknownOrUsedChallenge,
            (await shop.VerifyAsync("visit", World.Claim, (good with { Nonce = issuance.Nonce }).Encode())).Failure);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(37)]
    [InlineData(2_000_000)]
    public async Task M3_client_rejects_any_expiry_day_but_the_published_one(int days)
    {
        using var key = SoftwareIssuerSigningKey.Generate(DateTimeOffset.MaxValue.AddDays(-1));
        await Assert.ThrowsAsync<EnrollmentFailedException>(() => _w.EnrollAsync(2, _w.NewIssuer(key),
            reply => Resign(reply, key, c => c with { ExpiresAt = c.ExpiresAt + days * Protocol.SecondsPerDay })));
    }

    [Fact]
    public async Task M3_client_rejects_a_published_key_that_is_not_the_current_one()
    {
        using var second = SoftwareIssuerSigningKey.Generate(_w.Clock.Now.AddYears(1));
        await Assert.ThrowsAsync<EnrollmentFailedException>(() => _w.EnrollAsync(2, _w.NewIssuer(_w.SigningKey, second),
            reply => Resign(reply, second, c => c with { IssuerKeyId = second.Public.KeyId })));
    }

    [Theory]
    [InlineData("2027-01-10T23:59:59Z", "2027-01-11T00:00:01Z")]
    [InlineData("2027-01-10T23:59:30Z", "2027-01-10T23:59:30Z")]
    [InlineData("2027-01-11T00:00:30Z", "2027-01-11T00:00:30Z")]
    public async Task M3_enrolling_around_midnight_still_works(string before, string after)
    {
        _w.Clock.Now = DateTimeOffset.Parse(before);
        var challenge = await _w.Issuer.BeginAsync("alice", World.Claim);
        await _w.Client.EnrollAsync(_w.Issuer.PublicKeys, challenge, World.Claim, 1, (request, ct) =>
        {
            _w.Clock.Now = DateTimeOffset.Parse(after);
            return _w.Issuer.CompleteAsync("alice", request, ct);
        });
        Assert.Equal(1, await _w.Client.CountAsync(World.Claim));
    }

    private static byte[] Resign(byte[] reply, SoftwareIssuerSigningKey key, Func<Credential, Credential> edit) =>
        new IssuanceResponse(IssuanceResponse.Decode(reply).Credentials.Select(edit)
            .Select(c => c with { IssuerSignature = key.SignCredentialAsync(c.SignedBytes()).Result }).ToArray()).Encode();

    /// <summary>Stands in for hardware keys, with names and faults chosen by the test.</summary>
    private sealed class FakeHardware(string prefix = "", Action<string>? onDelete = null) : IDeviceKeyStore
    {
        public Dictionary<string, byte[]> Keys { get; } = [];
        private int _next;
        public Task<DeviceKey> CreateAsync(CancellationToken ct = default)
        {
            var (handle, seed) = (prefix + _next++, MlDsa65.GenerateSeed());
            Keys.Add(handle, seed);
            return Task.FromResult(new DeviceKey(handle, MlDsa65.GetPublicKey(seed)));
        }
        public Task<byte[]> SignAsync(string handle, byte[] message, SignaturePurpose purpose, CancellationToken ct = default) =>
            Task.FromResult(MlDsa65.Sign(Keys[handle], message, purpose));
        public Task DeleteAsync(string handle, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            onDelete?.Invoke(handle);
            Keys.Remove(handle);
            return Task.CompletedTask;
        }
    }

    private async Task<CredentialClient> EnrollWith(FakeHardware hardware, int count = 1)
    {
        var client = new CredentialClient(hardware, _w.Vault, _w.Clock);
        await client.EnrollAsync(_w.Issuer.PublicKeys, await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim, count,
            (request, ct) => _w.Issuer.CompleteAsync("alice", request, ct));
        return client;
    }

    [Theory]
    [InlineData("a key with spaces ")]
    [InlineData("clé-ключ-鍵-")]
    [InlineData("com.example.wallet.identity.devicekey.version1.production.instance.")]
    public async Task M4_unusual_key_names_work(string prefix)
    {
        var client = await EnrollWith(new FakeHardware(prefix));
        var answer = await client.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim), World.Shop, (_, _) => Task.FromResult(true));
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, answer)).IsValid);
    }

    [Fact]
    public async Task M4_unstorable_key_names_are_refused_without_harming_the_vault()
    {
        await _w.EnrollAsync(1);
        foreach (var prefix in new[] { new string('x', 5000), "\ud800" })
        {
            var hardware = new FakeHardware(prefix);
            await Assert.ThrowsAnyAsync<ArgumentException>(() => EnrollWith(hardware));
            Assert.Empty(hardware.Keys);
        }
        Assert.Equal(1, await _w.Client.CountAsync(World.Claim));
    }

    [Fact]
    public async Task M5_one_visitor_cannot_fill_the_store()
    {
        var shop = Shop(World.Shop, new InMemorySingleUseStore(_w.Clock, capacity: 10));
        for (var i = 0; i < 100; i++) await shop.CreateRequestAsync("attacker", World.Claim);
        await shop.CreateRequestAsync("honest", World.Claim);
    }

    [Fact]
    public async Task M5_full_store_has_its_own_error_and_recovers()
    {
        var shop = Shop(World.Shop, new InMemorySingleUseStore(_w.Clock, capacity: 10));
        for (var i = 0; i < 10; i++) await shop.CreateRequestAsync("visitor" + i, World.Claim);
        await Assert.ThrowsAsync<ChallengeStoreFullException>(() => shop.CreateRequestAsync("late", World.Claim));
        _w.Clock.Now += TimeSpan.FromMinutes(3);
        await shop.CreateRequestAsync("late", World.Claim);
    }

    [Fact]
    public async Task M5_newest_requests_survive_the_per_visitor_limit()
    {
        await _w.EnrollAsync(2);
        var first = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        var last = first;
        for (var i = 0; i < 5; i++) last = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        Assert.False((await _w.Verifier.VerifyAsync("visit", World.Claim, await _w.PresentAsync(first))).IsValid);
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, await _w.PresentAsync(last))).IsValid);
    }

    [Fact]
    public void M6_writer_wipes_outgrown_and_final_buffers()
    {
        var field = typeof(WireWriter).GetFields(BindingFlags.NonPublic | BindingFlags.Instance).Single(f => f.FieldType == typeof(byte[]));
        var writer = new WireWriter().Bytes(RandomNumberGenerator.GetBytes(32));
        var small = (byte[])field.GetValue(writer)!;
        writer.Bytes(RandomNumberGenerator.GetBytes(10_000));
        var large = (byte[])field.GetValue(writer)!;
        Assert.NotSame(small, large);
        writer.Dispose();
        Assert.All(new[] { small, large }, buffer => Assert.False(buffer.AsSpan().ContainsAnyExcept((byte)0)));
    }

    /// <summary>Hands the vault its own long-lived array, or nothing at all.</summary>
    private sealed class CachedKey(byte[]? key) : IVaultKeyProvider
    {
        public Task CopyKeyAsync(Memory<byte> destination, CancellationToken ct = default) { key?.CopyTo(destination); return Task.CompletedTask; }
    }

    [Fact]
    public async Task L1_vault_never_wipes_the_providers_key_or_accepts_an_empty_one()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var original = (byte[])key.Clone();
        var vault = new EncryptedFileVault(_w.VaultPath, new CachedKey(key));
        await vault.CreateAsync();
        Assert.Equal(original, key);
        await Assert.ThrowsAsync<InvalidOperationException>(() => new EncryptedFileVault(_w.VaultPath, new CachedKey(null)).CreateAsync());
    }

    [Fact]
    public async Task L2_cancelled_cleanup_still_destroys_every_key()
    {
        using var cancel = new CancellationTokenSource();
        var hardware = new FakeHardware(onDelete: _ => cancel.Cancel());
        var client = await EnrollWith(hardware, 4);
        _w.Clock.Now += TimeSpan.FromDays(20);
        await client.RemoveExpiredAsync(cancel.Token);
        Assert.Empty(hardware.Keys);
    }

    [Fact]
    public async Task L2_failed_key_deletion_is_retried_and_does_not_lose_the_answer()
    {
        var broken = true;
        var hardware = new FakeHardware(onDelete: _ => { if (broken) throw new IOException("hardware busy"); });
        var client = await EnrollWith(hardware);
        var answer = await client.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim), World.Shop, (_, _) => Task.FromResult(true));
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, answer)).IsValid);
        Assert.Single(hardware.Keys);
        Assert.Equal(0, await client.CountAsync(World.Claim)); // used, so never offered again

        broken = false;
        _w.Clock.Now += TimeSpan.FromDays(20);
        await client.RemoveExpiredAsync();
        Assert.Empty(hardware.Keys);
        Assert.Empty(await _w.Vault.GetExpiredAsync(long.MaxValue));
    }

    [Fact]
    public async Task L2_used_mark_survives_a_restart()
    {
        await _w.EnrollAsync(1);
        Assert.NotNull(await _w.Vault.TakeAsync(World.Claim, [World.IssuerId], 0)); // then the app dies
        Assert.Null(await _w.OpenVault(_w.VaultKey).TakeAsync(World.Claim, [World.IssuerId], 0));
    }

    [Fact]
    public void L3_folder_flush_reaches_the_operating_system()
    {
        // Real power loss cannot be tested here. This shows the native call works, and that failures are not ignored.
        FileDurability.FlushFolder(Path.GetTempPath());
        if (!OperatingSystem.IsWindows()) Assert.Throws<IOException>(() => FileDurability.FlushFolder("/no/such/folder"));
    }

    [Fact]
    public async Task L4_answering_the_prompt_too_late_spends_nothing()
    {
        await _w.EnrollAsync(1);
        var request = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        await Assert.ThrowsAsync<RequestRejectedException>(() => _w.Client.PresentAsync(request, World.Shop, (_, _) =>
        {
            _w.Clock.Now += TimeSpan.FromMinutes(30);
            return Task.FromResult(true);
        }));
        Assert.Equal(1, await _w.Client.CountAsync(World.Claim));
    }

    [Fact]
    public async Task L5_missing_session_is_refused_before_anything_is_used_up()
    {
        await _w.EnrollAsync(1);
        var answer = await _w.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
        await Assert.ThrowsAnyAsync<ArgumentException>(() => _w.Verifier.VerifyAsync(null!, World.Claim, answer));
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, answer)).IsValid);

        var challenge = await _w.Issuer.BeginAsync("alice", World.Claim);
        await _w.Client.EnrollAsync(_w.Issuer.PublicKeys, challenge, World.Claim, 1, async (request, ct) =>
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(() => _w.Issuer.CompleteAsync("", request, ct));
            return await _w.Issuer.CompleteAsync("alice", request, ct);
        });
    }

    [Fact]
    public void L5_extreme_options_are_refused()
    {
        var store = new InMemorySingleUseStore();
        VerifierOptions v = new() { Audience = World.Shop };
        IssuerOptions i = new() { IssuerId = World.IssuerId };
        foreach (var bad in new[] { v with { MaxCredentialLifetimeDays = int.MaxValue }, v with { RequestLifetime = TimeSpan.MaxValue }, v with { RequestLifetime = TimeSpan.Zero } })
            Assert.Throws<ArgumentException>(() => new CredentialVerifier(bad, [], store));
        foreach (var bad in new[] { i with { CredentialLifetimeDays = 91 }, i with { ChallengeLifetime = TimeSpan.FromDays(1) } })
            Assert.Throws<ArgumentException>(() => new CredentialIssuer(bad, [_w.SigningKey], store));
    }
}
