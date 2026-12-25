using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using Bareproof.Testing.Tests.Support;
using Bareproof.Verifier.OpenId;

namespace Bareproof.Testing.Tests;

/// <summary>An issuer that changes its key or its lifetime, with a real wallet and site.</summary>
public class KeyChangeTests
{
    private static readonly TimeSpan Week = TimeSpan.FromDays(7);
    private static readonly DateTimeOffset Replacement = TestKeys.NotBefore + Week;
    private static readonly CertifiedKey New = MakeNew();

    private static CertifiedKey MakeNew()
    {
        var key = new SoftwareSigningKey(TestKeys.Seed(41));
        return new(key, Certificates.CreateIssuerAsync(key, "Test issuer", Replacement, Replacement.AddYears(1)).Result);
    }

    private static TrustSnapshot Trust(int weeks, params CertifiedKey[] keys) =>
        new([new Core.TrustedIssuer(new IssuerDescription(Net.IssuerId, weeks, [.. keys.Select(k => k.CertificateDer)]), new HashSet<MdocClaim> { Net.Over18.Claim, Net.Member.Claim })], []);

    private static async Task<ProofFailure> ProveAsync(Net net, ProofPolicy? policy = null) =>
        (await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(policy), _ => true), policy)).Failure;

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Nobody_notices_a_key_change(bool encrypt)
    {
        using var net = new Net(encrypt, null, TestKeys.CertifiedIssuer, New) { Trust = Trust(2, TestKeys.CertifiedIssuer, New) };
        await net.CollectAsync(4);
        Assert.Equal(ProofFailure.None, await ProveAsync(net));

        foreach (var time in new[] { Replacement - TimeSpan.FromTicks(1), Replacement, Replacement + (2 * Week) - TimeSpan.FromTicks(1) })
        {
            net.Clock.Now = time;
            Assert.Equal(ProofFailure.None, await ProveAsync(net)); // From before the change.
        }
        Assert.Equal(0, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        await net.CollectAsync();
        Assert.Equal(ProofFailure.None, await ProveAsync(net)); // Signed by the new key.
    }

    [Fact]
    public async Task One_answer_can_hold_facts_from_before_and_after_the_change()
    {
        using var net = new Net(true, null, TestKeys.CertifiedIssuer, New) { Trust = Trust(2, TestKeys.CertifiedIssuer, New) };
        await net.CollectAsync();
        net.Clock.Now = Replacement;
        await net.CollectAsync(3, Net.Member);
        Assert.Equal(ProofFailure.None, await ProveAsync(net, ProofPolicy.AllOf(Net.Over18.Claim, Net.Member.Claim)));
    }

    [Fact]
    public async Task An_issuer_that_keeps_using_its_old_key_is_refused()
    {
        // It published the replacement, but never gave its servers the new key.
        using var net = new Net { Trust = Trust(2, TestKeys.CertifiedIssuer) };
        net.Clock.Now = Replacement;
        await net.CollectAsync();
        Assert.Equal(ProofFailure.None, await ProveAsync(net));
        net.Trust = Trust(2, TestKeys.CertifiedIssuer, New);
        Assert.Equal(ProofFailure.UntrustedIssuer, await ProveAsync(net));
    }

    [Theory]
    [InlineData(2, 1)]
    [InlineData(1, 2)]
    [InlineData(2, 12)]
    public async Task A_site_with_another_lifetime_refuses_until_it_has_the_right_text(int issued, int known)
    {
        using var net = new Net(issuerOptions: new() { IssuerId = Net.IssuerId, Facts = [Net.Over18], LifetimeWeeks = issued }) { Trust = Trust(issued, TestKeys.CertifiedIssuer) };
        await net.CollectAsync();
        net.Trust = Trust(known, TestKeys.CertifiedIssuer);
        Assert.Equal(ProofFailure.NotValidNow, await ProveAsync(net));
        net.Trust = Trust(issued, TestKeys.CertifiedIssuer);
        Assert.Equal(ProofFailure.None, await ProveAsync(net));
    }

    [Fact]
    public async Task A_site_that_lists_the_issuer_twice_refuses_until_it_is_listed_once()
    {
        using var net = new Net { Trust = Trust(2, TestKeys.CertifiedIssuer) };
        net.Clock.Now = Replacement + (7 * Week);
        await net.CollectAsync(); // The old key, long after its replacement started.
        net.Trust = new([.. Trust(2, TestKeys.CertifiedIssuer).Issuers, .. Trust(2, New).Issuers], []);
        Assert.Equal(ProofFailure.TrustUnavailable, await ProveAsync(net));
        net.Trust = Trust(2, TestKeys.CertifiedIssuer, New);
        Assert.Equal(ProofFailure.UntrustedIssuer, await ProveAsync(net));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(6)]
    public async Task The_old_key_is_refused_from_the_start_of_the_new_week(int minutes)
    {
        // The wallet allows 5 minutes for the week, but not the certificate of one week with the dates of another.
        using var net = new Net { Trust = Trust(2, TestKeys.CertifiedIssuer, New) };
        net.Clock.Now = Replacement + TimeSpan.FromMinutes(minutes);
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.CollectAsync());
        Assert.Contains("not signed under the issuer's current certificate", e.Message);
        Assert.Equal(0, net.Wallet.CredentialsLeft(Net.Over18.Claim));
    }

    [Fact]
    public async Task A_wallet_refuses_an_issuer_listed_twice()
    {
        using var net = new Net { Trust = new([.. Trust(2, TestKeys.CertifiedIssuer).Issuers, .. Trust(4, New).Issuers], []) };
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.CollectAsync());
        Assert.Contains("on the trust list twice", e.Message);
        Assert.Empty(net.Requests);
    }

    [Fact]
    public async Task Collecting_again_after_a_stolen_key_is_removed_works_at_once()
    {
        using var net = new Net(true, null, TestKeys.CertifiedIssuer, New) { Trust = Trust(2, TestKeys.CertifiedIssuer, New) };
        await net.CollectAsync(3);
        await net.CollectAsync(3, Net.Member);
        net.Clock.Now = Replacement;
        net.Trust = Trust(2, New);
        Assert.Equal(ProofFailure.UntrustedIssuer, await ProveAsync(net));

        // A batch that is refused removes nothing.
        net.ChangeJson("/credential", reply => reply["credentials"]!.AsArray().RemoveAt(0));
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.CollectAsync(3));
        Assert.Equal((2, 3), (net.Wallet.CredentialsLeft(Net.Over18.Claim), net.Wallet.CredentialsLeft(Net.Member.Claim)));
        net.Change = null;

        await net.CollectAsync(3);
        Assert.Equal((3, 0), (net.Wallet.CredentialsLeft(Net.Over18.Claim), net.Wallet.CredentialsLeft(Net.Member.Claim)));
        for (var i = 0; i < 3; i++) Assert.Equal(ProofFailure.None, await ProveAsync(net));
    }

    [Fact]
    public async Task A_slow_collection_from_before_the_change_does_not_undo_a_newer_one()
    {
        using var net = new Net(true, null, TestKeys.CertifiedIssuer, New) { Trust = Trust(2, TestKeys.CertifiedIssuer) };
        net.Clock.Now = Replacement - TimeSpan.FromMinutes(1);
        using var arrived = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var isFirst = 1;
        net.Change = (path, reply) =>
        {
            if (path == "/credential" && Interlocked.Exchange(ref isFirst, 0) == 1) { arrived.Set(); release.Wait(TimeSpan.FromSeconds(30)); }
            return reply;
        };
        var slow = Task.Run(() => net.CollectAsync(3));
        Assert.True(arrived.Wait(TimeSpan.FromSeconds(30)));

        net.Clock.Now = Replacement + TimeSpan.FromMinutes(1);
        net.Trust = Trust(2, New);
        var next = Task.Run(() => net.CollectAsync(3));
        await Task.WhenAny(next, Task.Delay(1000)); // It may finish first, or wait for the slow one.
        release.Set();
        await Task.WhenAll(slow, next);
        Assert.Equal(3, net.Wallet.CredentialsLeft(Net.Over18.Claim));
        for (var i = 0; i < 3; i++) Assert.Equal(ProofFailure.None, await ProveAsync(net));
    }

    [Fact]
    public async Task Collecting_again_deletes_facts_that_the_issuer_may_no_longer_state()
    {
        using var net = new Net { Trust = Trust(2, TestKeys.CertifiedIssuer) };
        await net.CollectAsync(3);
        net.Trust = Net.Trusting(TestKeys.IssuerCertificate, Net.Member.Claim);
        await net.CollectAsync(3, Net.Member);
        Assert.Equal((0, 3), (net.Wallet.CredentialsLeft(Net.Over18.Claim), net.Wallet.CredentialsLeft(Net.Member.Claim)));
    }

    [Fact]
    public async Task A_stalled_issuer_does_not_hold_up_another()
    {
        using var net = new Net { Trust = new([.. Trust(2, TestKeys.CertifiedIssuer).Issuers, new(new IssuerDescription("https://other.example", 2, [New.CertificateDer]), new HashSet<MdocClaim> { Net.Member.Claim })], []) };
        using var arrived = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        net.Change = (path, reply) =>
        {
            if (reply.RequestMessage!.RequestUri!.Host == "id.example") { arrived.Set(); release.Wait(TimeSpan.FromSeconds(30)); }
            return reply;
        };
        var stalled = Task.Run(() => net.CollectAsync(3));
        try
        {
            Assert.True(arrived.Wait(TimeSpan.FromSeconds(30)));
            var link = (await net.OfferAsync(withCode: false)).Link.Replace("id.example", "other.example");
            // Nobody is at the other address, so getting that far shows that it did not wait.
            await Assert.ThrowsAsync<InvalidOperationException>(() => net.Wallet.CollectAsync(link, null, 1).WaitAsync(TimeSpan.FromSeconds(10)));
        }
        finally
        {
            release.Set();
            await stalled;
        }
    }

    [Fact]
    public async Task Collecting_again_keeps_the_credentials_that_sites_still_accept()
    {
        using var net = new Net(true, null, TestKeys.CertifiedIssuer, New) { Trust = Trust(2, TestKeys.CertifiedIssuer, New) };
        await net.CollectAsync(3);
        net.Clock.Now = Replacement;
        await net.CollectAsync(3);
        Assert.Equal(6, net.Wallet.CredentialsLeft(Net.Over18.Claim));
        for (var i = 0; i < 6; i++) Assert.Equal(ProofFailure.None, await ProveAsync(net));
    }

    [Fact]
    public async Task After_a_stolen_key_is_removed_the_wallet_and_the_site_both_need_the_new_text()
    {
        using var net = new Net(true, null, New) { Trust = Trust(2, TestKeys.CertifiedIssuer) };
        net.Clock.Now = Replacement;
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.CollectAsync());
        Assert.Contains("not signed under the issuer's current certificate", e.Message);
        net.Trust = Trust(2, New);
        await net.CollectAsync();
        Assert.Equal(ProofFailure.None, await ProveAsync(net));
    }
}
