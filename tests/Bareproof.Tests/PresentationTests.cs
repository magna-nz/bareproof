using Bareproof.Client;
using Bareproof.Core;
using Bareproof.Issuer;
using Bareproof.Verifier;

namespace Bareproof.Tests;

public sealed class PresentationTests : IDisposable
{
    private readonly World _w = new();
    public void Dispose() => _w.Dispose();

    private async Task Fails(VerificationFailure expected, byte[] response, string session = "visit", CredentialVerifier? at = null, string claim = World.Claim) =>
        Assert.Equal(expected, (await (at ?? _w.Verifier).VerifyAsync(session, claim, response)).Failure);

    private async Task<PresentationResponse> GoodResponse()
    {
        await _w.EnrollAsync();
        return PresentationResponse.Decode(await _w.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim)));
    }

    [Fact]
    public async Task Proves_the_claim()
    {
        var result = await _w.Verifier.VerifyAsync("visit", World.Claim, (await GoodResponse()).Encode());
        Assert.True(result.IsValid);
        Assert.Equal((World.Claim, World.IssuerId), (result.Claim, result.IssuerId));
        Assert.Equal(2, await _w.Client.CountAsync(World.Claim));
    }

    [Fact]
    public async Task Two_visits_share_nothing_unique_to_the_user()
    {
        var a = (await GoodResponse()).Credential;
        var b = PresentationResponse.Decode(await _w.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim))).Credential;
        Assert.NotEqual(a.DevicePublicKey, b.DevicePublicKey);
        Assert.NotEqual(a.IssuerSignature, b.IssuerSignature);

        // The rest matches, and is also the same for an unrelated user.
        using var other = new World();
        await other.EnrollAsync(1, _w.Issuer);
        var c = PresentationResponse.Decode(await other.PresentAsync(await _w.Verifier.CreateRequestAsync("v2", World.Claim))).Credential;
        foreach (var x in new[] { b, c })
        {
            Assert.Equal((a.IssuerId, a.Claim, a.ExpiresAt), (x.IssuerId, x.Claim, x.ExpiresAt));
            Assert.Equal(a.IssuerKeyId, x.IssuerKeyId);
        }
    }

    [Fact]
    public async Task Replay_is_rejected()
    {
        var response = (await GoodResponse()).Encode();
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, response)).IsValid);
        await Fails(VerificationFailure.UnknownOrUsedChallenge, response);
    }

    [Fact]
    public async Task Simultaneous_replays_succeed_once()
    {
        var response = (await GoodResponse()).Encode();
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => _w.Verifier.VerifyAsync("visit", World.Claim, response))));
        Assert.Single(results, r => r.IsValid);
    }

    [Fact]
    public async Task Captured_response_fails_against_a_new_request()
    {
        var captured = await GoodResponse();
        var fresh = PresentationRequest.Decode(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
        await Fails(VerificationFailure.InvalidDeviceSignature, (captured with { Nonce = fresh.Nonce }).Encode());
    }

    [Fact]
    public async Task Response_from_another_visitors_session_is_rejected() =>
        await Fails(VerificationFailure.WrongSession, (await GoodResponse()).Encode(), session: "someone-else");

    [Fact]
    public async Task Client_refuses_a_request_relayed_by_another_site()
    {
        await _w.EnrollAsync();
        var request = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        await Assert.ThrowsAsync<RequestRejectedException>(() => _w.PresentAsync(request, at: "https://evil.example"));
        Assert.Equal(3, await _w.Client.CountAsync(World.Claim));
    }

    [Fact]
    public async Task Changing_the_audience_breaks_the_signature()
    {
        await _w.EnrollAsync();
        var real = PresentationRequest.Decode(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
        var answer = await _w.PresentAsync((real with { Audience = "https://evil.example" }).Encode(), at: "https://evil.example");
        await Fails(VerificationFailure.InvalidDeviceSignature, answer);
    }

    [Fact]
    public async Task Forged_and_altered_credentials_are_rejected()
    {
        var good = await GoodResponse();
        var seed = MlDsa65.GenerateSeed();
        using var fakeIssuer = SoftwareIssuerSigningKey.Generate(_w.Clock.Now.AddYears(1));
        var body = good.Credential with { DevicePublicKey = MlDsa65.GetPublicKey(seed) };
        var signedByAttacker = body with { IssuerSignature = await fakeIssuer.SignCredentialAsync(body.SignedBytes()) };

        foreach (var forged in new[] { body, signedByAttacker, signedByAttacker with { IssuerKeyId = fakeIssuer.Public.KeyId },
            good.Credential with { ExpiresAt = good.Credential.ExpiresAt + 86_400 } })
        {
            var request = PresentationRequest.Decode(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
            var signature = MlDsa65.Sign(seed, request.TranscriptFor(forged), SignaturePurpose.Presentation);
            await Fails(VerificationFailure.InvalidCredential, new PresentationResponse(request.Nonce, forged, signature).Encode());
        }
    }

    [Fact]
    public async Task Stolen_credential_is_useless_without_its_device_key()
    {
        var stolen = (await GoodResponse()).Credential;
        var request = PresentationRequest.Decode(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
        var signature = MlDsa65.Sign(MlDsa65.GenerateSeed(), request.TranscriptFor(stolen), SignaturePurpose.Presentation);
        await Fails(VerificationFailure.InvalidDeviceSignature, new PresentationResponse(request.Nonce, stolen, signature).Encode());
    }

    [Fact]
    public async Task Credential_for_one_claim_cannot_answer_another()
    {
        var shop = _w.NewVerifier(World.Shop, _w.Issuer.PublicKeys, World.Claim, "is_admin");
        var good = await GoodResponse();
        var request = PresentationRequest.Decode(await shop.CreateRequestAsync("visit", "is_admin"));
        await Fails(VerificationFailure.WrongClaim, (good with { Nonce = request.Nonce }).Encode(), at: shop, claim: "is_admin");
    }

    [Fact]
    public async Task Issuer_is_trusted_only_for_its_allowed_claims() =>
        await Assert.ThrowsAsync<InvalidOperationException>(() => _w.Verifier.CreateRequestAsync("visit", "is_admin"));

    [Fact]
    public async Task Expired_credentials_are_rejected_by_both_sides()
    {
        await _w.EnrollAsync();
        var stored = await _w.Vault.TakeAsync(World.Claim, [World.IssuerId], _w.Clock.Now.ToUnixTimeSeconds());
        _w.Clock.Now += TimeSpan.FromDays(16);
        var bytes = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        await Assert.ThrowsAsync<OutOfCredentialsException>(() => _w.PresentAsync(bytes));

        var request = PresentationRequest.Decode(bytes);
        var signature = await _w.Vault.SignAsync(stored!.KeyHandle, request.TranscriptFor(stored.Credential), SignaturePurpose.Presentation);
        await Fails(VerificationFailure.CredentialExpired, new PresentationResponse(request.Nonce, stored.Credential, signature).Encode());
    }

    [Fact]
    public async Task Late_answers_are_rejected()
    {
        var response = (await GoodResponse()).Encode();
        _w.Clock.Now += TimeSpan.FromMinutes(3);
        await Fails(VerificationFailure.UnknownOrUsedChallenge, response);
    }

    [Fact]
    public async Task Declining_consent_shares_and_spends_nothing()
    {
        await _w.EnrollAsync();
        ConsentRequest? shown = null;
        var request = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        await Assert.ThrowsAsync<OperationCanceledException>(() => _w.Client.PresentAsync(request, World.Shop, (c, _) => { shown = c; return Task.FromResult(false); }));
        Assert.Equal(new ConsentRequest(World.Shop, World.Claim), shown);
        Assert.Equal(3, await _w.Client.CountAsync(World.Claim));
    }

    [Fact]
    public async Task Running_out_is_an_error_not_a_reuse()
    {
        await _w.EnrollAsync(1);
        await _w.PresentAsync(await _w.Verifier.CreateRequestAsync("visit", World.Claim));
        var next = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        await Assert.ThrowsAsync<OutOfCredentialsException>(() => _w.PresentAsync(next));
    }

    [Fact]
    public async Task Key_rotation_keeps_old_credentials_valid_and_removal_revokes_them()
    {
        await _w.EnrollAsync();
        using var newKey = SoftwareIssuerSigningKey.Generate(_w.Clock.Now.AddYears(2));
        var rotated = _w.NewIssuer(newKey, _w.SigningKey);
        var shop = _w.NewVerifier(World.Shop, IssuerKeySet.Decode(rotated.PublicKeys.Encode()));
        Assert.True((await shop.VerifyAsync("visit", World.Claim, await _w.PresentAsync(await shop.CreateRequestAsync("visit", World.Claim)))).IsValid);

        var strict = _w.NewVerifier(World.Shop, _w.NewIssuer(newKey).PublicKeys);
        await Fails(VerificationFailure.InvalidCredential, await _w.PresentAsync(await strict.CreateRequestAsync("visit", World.Claim)), at: strict);
    }

    /// <summary>Never uses up its entry, so a rejection below cannot just mean "already used".</summary>
    private sealed class StickyStore : ISingleUseStore
    {
        private byte[] _key = [], _value = [];
        public Task PutAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, CancellationToken ct = default) { (_key, _value) = (key, value); return Task.CompletedTask; }
        public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default) => Task.FromResult(key.AsSpan().SequenceEqual(_key) ? _value : null);
    }

    [Fact]
    public async Task Flipping_any_sampled_bit_is_rejected()
    {
        await _w.EnrollAsync(1);
        var shop = new CredentialVerifier(new VerifierOptions { Audience = World.Shop },
            [new TrustedIssuer(_w.Issuer.PublicKeys, new HashSet<string> { World.Claim })], new StickyStore(), _w.Clock);
        var good = await _w.PresentAsync(await shop.CreateRequestAsync("visit", World.Claim));
        Assert.True((await shop.VerifyAsync("visit", World.Claim, good)).IsValid);
        for (var i = 0; i < good.Length; i += 23)
        {
            var bad = (byte[])good.Clone();
            bad[i] ^= (byte)(1 << (i % 8));
            Assert.False((await shop.VerifyAsync("visit", World.Claim, bad)).IsValid, $"byte {i}");
        }
        Assert.True((await shop.VerifyAsync("visit", World.Claim, good)).IsValid);
    }

    /// <summary>A properly signed answer containing any credential the given issuer key is willing to sign.</summary>
    private async Task<byte[]> AnswerWith(CredentialVerifier shop, string issuerId, SoftwareIssuerSigningKey key, DateTimeOffset expiresAt)
    {
        var request = PresentationRequest.Decode(await shop.CreateRequestAsync("visit", World.Claim));
        var seed = MlDsa65.GenerateSeed();
        var unsigned = new Credential(issuerId, key.Public.KeyId, World.Claim, MlDsa65.GetPublicKey(seed), expiresAt.ToUnixTimeSeconds(), []);
        var credential = unsigned with { IssuerSignature = await key.SignCredentialAsync(unsigned.SignedBytes()) };
        return new PresentationResponse(request.Nonce, credential,
            MlDsa65.Sign(seed, request.TranscriptFor(credential), SignaturePurpose.Presentation)).Encode();
    }

    [Fact]
    public async Task Verifier_limits_how_far_ahead_a_credential_may_expire()
    {
        Assert.True((await _w.Verifier.VerifyAsync("visit", World.Claim, await AnswerWith(_w.Verifier, World.IssuerId, _w.SigningKey, _w.Clock.Now.AddDays(90)))).IsValid);
        await Fails(VerificationFailure.ExpiryNotAllowed, await AnswerWith(_w.Verifier, World.IssuerId, _w.SigningKey, _w.Clock.Now.AddDays(92)));
    }

    [Fact]
    public async Task Verifier_rejects_a_credential_outliving_its_issuer_key()
    {
        using var ending = SoftwareIssuerSigningKey.Generate(_w.Clock.Now.AddDays(10));
        var shop = _w.NewVerifier(World.Shop, new IssuerKeySet(World.IssuerId, 14, [ending.Public]));
        await Fails(VerificationFailure.InvalidCredential, await AnswerWith(shop, World.IssuerId, ending, _w.Clock.Now.AddDays(11)), at: shop);
    }

    [Fact]
    public async Task Trusted_issuer_cannot_vouch_for_a_claim_only_another_may_make()
    {
        using var library = SoftwareIssuerSigningKey.Generate(_w.Clock.Now.AddYears(1));
        var shop = new CredentialVerifier(new VerifierOptions { Audience = World.Shop },
            [new TrustedIssuer(_w.Issuer.PublicKeys, new HashSet<string> { World.Claim }),
             new TrustedIssuer(new IssuerKeySet("https://library.example", 14, [library.Public]), new HashSet<string> { "library_member" })],
            new InMemorySingleUseStore(_w.Clock), _w.Clock);
        await Fails(VerificationFailure.UntrustedIssuer, await AnswerWith(shop, "https://library.example", library, _w.Clock.Now.AddDays(5)), at: shop);
    }

    [Fact]
    public async Task Client_refuses_an_expired_request_without_spending_a_credential()
    {
        await _w.EnrollAsync();
        var request = await _w.Verifier.CreateRequestAsync("visit", World.Claim);
        _w.Clock.Now += TimeSpan.FromMinutes(5);
        await Assert.ThrowsAsync<RequestRejectedException>(() => _w.PresentAsync(request));
        Assert.Equal(3, await _w.Client.CountAsync(World.Claim));
    }
}
