using Bareproof.Client;
using Bareproof.Core;
using Bareproof.Issuer;

namespace Bareproof.Tests;

public sealed class IssuanceTests : IDisposable
{
    private readonly World _w = new();
    public void Dispose() => _w.Dispose();

    private static IssuanceRequest Request(byte[] challengeBytes, string claim, params byte[][] seeds)
    {
        var challenge = IssuanceChallenge.Decode(challengeBytes);
        return new IssuanceRequest(challenge.Nonce, claim, seeds.Select(seed =>
        {
            var key = MlDsa65.GetPublicKey(seed);
            return new DeviceKeyProof(key, MlDsa65.Sign(seed, challenge.TranscriptFor(claim, key), SignaturePurpose.Enrollment));
        }).ToArray());
    }

    private Task Refused(string session, IssuanceRequest request) =>
        Assert.ThrowsAsync<IssuanceRefusedException>(() => _w.Issuer.CompleteAsync(session, request.Encode()));

    [Fact]
    public async Task Cannot_upgrade_to_a_claim_that_was_not_approved() =>
        await Refused("alice", Request(await _w.Issuer.BeginAsync("alice", World.Claim), "is_admin", MlDsa65.GenerateSeed()));

    [Fact]
    public async Task Cannot_use_another_users_approval() =>
        await Refused("mallory", Request(await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim, MlDsa65.GenerateSeed()));

    [Fact]
    public async Task Approval_works_once()
    {
        var request = Request(await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim, MlDsa65.GenerateSeed());
        await _w.Issuer.CompleteAsync("alice", request.Encode());
        await Refused("alice", request);
    }

    [Fact]
    public async Task Approval_expires()
    {
        var request = Request(await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim, MlDsa65.GenerateSeed());
        _w.Clock.Now += TimeSpan.FromMinutes(6);
        await Refused("alice", request);
    }

    [Fact]
    public async Task Cannot_certify_a_key_you_do_not_hold()
    {
        var request = Request(await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim, MlDsa65.GenerateSeed());
        var stolen = MlDsa65.GetPublicKey(MlDsa65.GenerateSeed());
        await Refused("alice", request with { Keys = [request.Keys[0] with { PublicKey = stolen }] });
    }

    [Fact]
    public async Task Cannot_reuse_a_device_key_in_a_batch()
    {
        var seed = MlDsa65.GenerateSeed();
        await Refused("alice", Request(await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim, seed, seed));
    }

    [Fact]
    public async Task Batch_size_is_limited() =>
        await Refused("alice", Request(await _w.Issuer.BeginAsync("alice", World.Claim), World.Claim,
            Enumerable.Range(0, 21).Select(_ => MlDsa65.GenerateSeed()).ToArray()));

    [Fact]
    public async Task Client_rejects_a_forged_issuer_signature()
    {
        await Assert.ThrowsAsync<EnrollmentFailedException>(() => _w.EnrollAsync(tamper: reply => { reply[^1] ^= 1; return reply; }));
        Assert.Equal(0, await _w.Client.CountAsync(World.Claim));
    }

    [Theory]
    [InlineData(0, 1)]          // an odd second, unique to this user
    [InlineData(1, 86_400)]     // one credential in the batch differs from the rest
    public async Task Client_rejects_correctly_signed_credentials_that_carry_a_tracking_tag(int index, long shift)
    {
        await Assert.ThrowsAsync<EnrollmentFailedException>(() => _w.EnrollAsync(tamper: reply =>
        {
            var list = IssuanceResponse.Decode(reply).Credentials.ToArray();
            var tagged = list[index] with { ExpiresAt = list[index].ExpiresAt + shift };
            list[index] = tagged with { IssuerSignature = _w.SigningKey.SignCredentialAsync(tagged.SignedBytes()).Result };
            return new IssuanceResponse(list).Encode();
        }));
    }

    [Fact]
    public async Task Failed_enrollment_leaves_no_keys_behind()
    {
        await _w.EnrollAsync(1);
        var before = new FileInfo(_w.VaultPath).Length;
        await Assert.ThrowsAsync<EnrollmentFailedException>(() => _w.EnrollAsync(tamper: _ => [1, 2, 3]));
        Assert.Equal(before, new FileInfo(_w.VaultPath).Length);
    }

    /// <summary>Lets the issuer itself misbehave: edits a one-credential reply and signs it properly.</summary>
    private Task ClientRejects(string because, Func<Credential, Credential> edit) => RejectsWith(because, () => _w.EnrollAsync(1, tamper: reply =>
    {
        var edited = edit(IssuanceResponse.Decode(reply).Credentials[0]);
        return new IssuanceResponse([edited with { IssuerSignature = _w.SigningKey.SignCredentialAsync(edited.SignedBytes()).Result }]).Encode();
    }));

    private static async Task RejectsWith(string because, Func<Task> action) =>
        Assert.Contains(because, (await Assert.ThrowsAsync<EnrollmentFailedException>(action)).Message);

    [Fact]
    public Task Client_rejects_an_odd_expiry_even_when_the_whole_batch_shares_it() =>
        ClientRejects("track the user", c => c with { ExpiresAt = c.ExpiresAt + 1 });

    [Fact]
    public Task Client_rejects_a_credential_for_another_claim() => ClientRejects("does not match", c => c with { Claim = "age_under_18" });

    [Fact]
    public Task Client_rejects_a_credential_for_another_device_key() =>
        ClientRejects("does not match", c => c with { DevicePublicKey = MlDsa65.GetPublicKey(MlDsa65.GenerateSeed()) });

    [Fact]
    public async Task Issuer_will_not_sign_beyond_its_keys_end_date()
    {
        using var ending = SoftwareIssuerSigningKey.Generate(_w.Clock.Now.AddDays(10));
        await Assert.ThrowsAsync<InvalidOperationException>(() => _w.EnrollAsync(1, _w.NewIssuer(ending)));
    }
}
