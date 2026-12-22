using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Amazon.KeyManagementService.Model;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;
using Bareproof.Testing.Tests.Support;

namespace Bareproof.Aws.Tests;

public class KmsSigningKeyTests
{
    private const string Id = "1234abcd-12ab-34cd-56ef-1234567890ab";
    private readonly FakeKms _kms = new();
    private readonly string _arn;

    public KmsSigningKeyTests() => _arn = _kms.Add(Id, TestKeys.IssuerSeed);

    private Task<KmsSigningKey> LoadAsync(string id = Id) => KmsSigningKey.LoadAsync(_kms.Client, id);

    [Fact]
    public async Task Loads_the_public_key_and_signs()
    {
        var key = await LoadAsync();
        Assert.Equal(_arn, key.KeyArn);
        Assert.Equal(TestKeys.Issuer.PublicKey, key.PublicKey);
        var signature = await key.SignAsync([1, 2, 3]);
        Assert.True(MlDsa.Verify(TestKeys.Issuer.PublicKey, [1, 2, 3], signature));
    }

    /// <summary>
    /// OpenSSL 3.6 made this signature from the digest alone: pkeyutl -sign -pkeyopt mu:1, with a key from the seed 00 01 .. 1f.
    /// It shows that our digest is the standard one, without relying on our own code or on BouncyCastle.
    /// </summary>
    [Fact]
    public async Task Sends_the_digest_that_openssl_signs()
    {
        byte[] message = [.. Enumerable.Range(0, 5000).Select(i => (byte)(i % 251))];
        _kms.Add("openssl", [.. Enumerable.Range(0, 32).Select(i => (byte)i)]);
        var key = await LoadAsync("openssl");
        await key.SignAsync(message);
        Assert.Equal("b019db45e806190459ce8234c0b22c233ff5c82a155c263565402983672ead4dc7c048e828ac795c414b7eb90f4950507da1607acf40ec8bc1bae630fa8c89d0",
            Convert.ToHexStringLower(Convert.FromBase64String((string)_kms.Calls.Last().Body["Message"]!)));
        Assert.True(MlDsa.Verify(key.PublicKey, message, File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "openssl-mu-signature.bin"))));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(64)]
    [InlineData(4096)]
    [InlineData(4097)] // KMS refuses whole messages from here.
    [InlineData(100_000)]
    public async Task Signs_any_size_and_sends_only_the_digest(int size)
    {
        var message = RandomNumberGenerator.GetBytes(size);
        var key = await LoadAsync();
        var signature = await key.SignAsync(message);
        Assert.True(MlDsa.Verify(key.PublicKey, message, signature));

        var sent = _kms.Calls.Last().Body;
        Assert.Equal(["KeyId", "Message", "MessageType", "SigningAlgorithm"], sent.Select(p => p.Key).Order());
        Assert.Equal(_arn, (string)sent["KeyId"]!);
        Assert.Equal(64, Convert.FromBase64String((string)sent["Message"]!).Length);
    }

    [Theory]
    [InlineData("alias/issuer")]
    [InlineData("arn:aws:kms:us-east-1:111122223333:alias/issuer")]
    public async Task Refuses_aliases_without_asking_KMS(string id)
    {
        Assert.Contains(id, (await Assert.ThrowsAsync<SigningKeyException>(() => LoadAsync(id))).Message);
        await Assert.ThrowsAsync<ArgumentException>(() => LoadAsync(""));
        await Assert.ThrowsAsync<ArgumentException>(() => LoadAsync(" "));
        Assert.Empty(_kms.Calls);
    }

    [Theory]
    [InlineData("KeySpec", "ML_DSA_44")]
    [InlineData("KeySpec", "ML_DSA_87")]
    [InlineData("KeySpec", "ECC_NIST_P256")]
    [InlineData("KeySpec", null)]
    [InlineData("KeyUsage", "ENCRYPT_DECRYPT")]
    [InlineData("KeyUsage", null)]
    public async Task Refuses_other_kinds_of_key(string field, string? value)
    {
        _kms.Change = (_, reply) => { if (value is null) reply.Remove(field); else reply[field] = value; };
        Assert.Contains(Id, (await Assert.ThrowsAsync<SigningKeyException>(() => LoadAsync())).Message);
    }

    [Fact]
    public async Task Refuses_a_damaged_public_key()
    {
        byte[] good = [];
        _kms.Change = (_, reply) => good = Convert.FromBase64String((string)reply["PublicKey"]!);
        await LoadAsync();
        foreach (var bad in new byte[][] { [], good[..^1], [.. good, 0], good[22..], TestKeys.Flip(good, 0), TestKeys.Flip(good, 14), TestKeys.Flip(good, 21) })
        {
            _kms.Change = (_, reply) => reply["PublicKey"] = Convert.ToBase64String(bad);
            await Assert.ThrowsAsync<SigningKeyException>(() => LoadAsync());
        }
        _kms.Change = (_, reply) => reply.Remove("PublicKey");
        await Assert.ThrowsAsync<SigningKeyException>(() => LoadAsync());
        _kms.Change = (_, reply) => reply.Remove("KeyId");
        await Assert.ThrowsAsync<SigningKeyException>(() => LoadAsync());
    }

    /// <summary>The whole answer is for another good key, so nothing else would notice.</summary>
    [Fact]
    public async Task Refuses_an_answer_about_another_key()
    {
        var other = _kms.Add("5678abcd-12ab-34cd-56ef-1234567890ab", TestKeys.SiteSeed);
        var answer = (await KmsSigningKey.LoadAsync(_kms.Client, other)).PublicKey;
        foreach (var named in new[] { other, "x" + _arn, _arn + "x", "arn:aws:kms:us-east-1:111122223333:key/x" + Id, Id })
        {
            _kms.Change = (_, reply) =>
            {
                reply["KeyId"] = named;
                reply["PublicKey"] = Convert.ToBase64String([.. Convert.FromBase64String((string)reply["PublicKey"]!)[..22], .. answer]);
            };
            foreach (var asked in new[] { Id, _arn })
            {
                if (asked == Id && named.EndsWith(":key/" + Id)) continue; // An ID does not say which account.
                Assert.Contains(named, (await Assert.ThrowsAsync<SigningKeyException>(() => LoadAsync(asked))).Message);
            }
        }
        _kms.Change = null;
        Assert.Equal(_arn, (await LoadAsync(_arn)).KeyArn);
    }

    [Fact]
    public async Task Refuses_a_signature_that_is_wrong()
    {
        var key = await LoadAsync();
        var other = MlDsa.Sign(TestKeys.SiteSeed, [1]);
        Action<JsonObject>[] changes =
        [
            r => r["Signature"] = Convert.ToBase64String(TestKeys.Flip(Convert.FromBase64String((string)r["Signature"]!), 100)),
            r => r["Signature"] = Convert.ToBase64String(other),
            r => r["Signature"] = "",
            r => r.Remove("Signature"),
        ];
        foreach (var change in changes)
        {
            _kms.Change = (_, reply) => change(reply);
            await Assert.ThrowsAsync<SigningKeyException>(() => key.SignAsync([1]));
        }
        _kms.Change = null;
        Assert.NotEmpty(await key.SignAsync([1]));
    }

    [Fact]
    public async Task A_disabled_key_stops_signing_and_can_come_back()
    {
        var key = await LoadAsync();
        _kms.Fail = (_, _) => "DisabledException";
        Assert.IsType<DisabledException>((await Assert.ThrowsAsync<SigningKeyException>(() => key.SignAsync([1]))).InnerException);
        _kms.Fail = null;
        Assert.NotEmpty(await key.SignAsync([1]));
    }

    [Fact]
    public async Task Failures_name_the_action_the_key_and_the_AWS_error()
    {
        async Task FailsAsync(string message, Func<Task> action) => Assert.Equal(message, (await Assert.ThrowsAsync<SigningKeyException>(action)).Message);
        await FailsAsync("AWS KMS GetPublicKey failed for the key 'nobody' with NotFoundException.", () => LoadAsync("nobody"));
        var key = await LoadAsync();
        _kms.Fail = (_, _) => "AccessDeniedException"; // The AWS client has no type for this one.
        await FailsAsync($"AWS KMS GetPublicKey failed for the key '{Id}' with AccessDeniedException.", () => LoadAsync());
        await FailsAsync($"AWS KMS Sign failed for the key '{_arn}' with AccessDeniedException.", () => key.SignAsync([1]));

        _kms.Fail = (_, _) => throw new HttpRequestException("private detail");
        var unreachable = await Assert.ThrowsAsync<SigningKeyException>(() => key.SignAsync([1]));
        Assert.Contains(_arn, unreachable.Message);
        Assert.DoesNotContain("private", unreachable.Message);

        _kms.Fail = (_, _) => throw new TaskCanceledException(); // A timeout inside the AWS client.
        await Assert.ThrowsAsync<SigningKeyException>(() => key.SignAsync([1]));
    }

    [Fact]
    public async Task Can_be_cancelled()
    {
        var key = await LoadAsync();
        _kms.Gate = new TaskCompletionSource().Task;
        using var cancel = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => key.SignAsync([1], cancel.Token));
    }

    [Fact]
    public async Task Makes_its_own_certificate_and_issues_a_whole_batch()
    {
        var key = await LoadAsync();
        var certificate = await Certificates.CreateIssuerAsync(key, "Example Bank", TestKeys.NotBefore, TestKeys.NotAfter);
        var net = new Net(issuerKeys: new CertifiedKey(key, certificate)) { Trust = Net.Trusting(certificate, Net.Over18.Claim) };

        var before = _kms.Count("Sign");
        Assert.Equal(20, await net.CollectAsync(20));
        Assert.Equal(20, _kms.Count("Sign") - before);
        Assert.True((await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).IsValid);
    }

    /// <summary>The person can try the same offer again once KMS is back.</summary>
    [Fact]
    public async Task A_KMS_failure_issues_nothing_and_tells_only_the_app_why()
    {
        var key = await LoadAsync();
        var certificate = await Certificates.CreateIssuerAsync(key, "Example Bank", TestKeys.NotBefore, TestKeys.NotAfter);
        var net = new Net(issuerKeys: new CertifiedKey(key, certificate)) { Trust = Net.Trusting(certificate, Net.Over18.Claim) };
        _kms.Fail = (_, _) => "ThrottlingException";
        var replies = new List<string>();
        net.Change = (_, reply) => { replies.Add(reply.Content.ReadAsStringAsync().Result); return reply; };
        await Assert.ThrowsAnyAsync<Exception>(() => net.CollectAsync());
        Assert.Contains("temporarily_unavailable", replies[^1]);
        Assert.All(replies, r => Assert.DoesNotContain("Throttling", r));
        Assert.All(replies, r => Assert.DoesNotContain("arn:", r));
        var refusal = Assert.Single(net.Refusals);
        Assert.True(refusal.IsFault);
        Assert.Equal($"AWS KMS Sign failed for the key '{_arn}' with ThrottlingException.", refusal.Detail);
        net.Change = null;

        _kms.Fail = null;
        Assert.Equal(3, await net.CollectAsync());
    }
}
