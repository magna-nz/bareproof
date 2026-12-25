using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using Bareproof.Verifier.OpenId;
using Bareproof.Verifier.Tests.Support;

namespace Bareproof.Verifier.Tests;

/// <summary>A credential must have the certificate and the dates that its issuer used in the week it was signed.</summary>
public class PublishedTermsTests
{
    private static readonly TimeSpan Week = TimeSpan.FromDays(7);
    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);
    private static readonly DateTimeOffset Start = TestKeys.NotBefore;
    /// <summary>The Monday when New takes over from Old.</summary>
    private static readonly DateTimeOffset Replacement = Start + (4 * Week);
    private static readonly CertifiedKey Old = TestKeys.CertifiedIssuer;
    private static readonly CertifiedKey New = Make(41, Replacement);

    private readonly Site _site = new() { Trust = Trust(2, Old, New) };

    private static CertifiedKey Make(byte seed, DateTimeOffset start, DateTimeOffset? end = null)
    {
        var key = new SoftwareSigningKey(TestKeys.Seed(seed));
        return new(key, Certificates.CreateIssuerAsync(key, "Test issuer", start, end ?? start.AddYears(1)).Result);
    }

    private static Core.TrustedIssuer Issuer(string id, int weeks, MdocClaim[] claims, params byte[][] certificates) =>
        new(new IssuerDescription(id, weeks, certificates), claims.ToHashSet());

    private static Core.Trust.TrustSnapshot Trust(int weeks, params CertifiedKey[] keys) =>
        new([Issuer(Site.IssuerId, weeks, [MdocClaim.AgeOver18], [.. keys.Select(k => k.CertificateDer)])], []);

    private async Task<ProofFailure> TryAsync(DateTimeOffset now, CertifiedKey issuer, DateTimeOffset signed, int weeks = 2)
    {
        _site.Clock.Now = now;
        var asked = await _site.AskAsync();
        var response = await asked.ProveAsync(issuer: issuer, dates: ValidityPeriod.For(signed, weeks));
        var result = await _site.CompleteAsync(Asked.Code(await asked.SendAsync(response)));
        Assert.Equal(result.IsValid ? 1 : 0, result.Facts.Count);
        return result.Failure;
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(40)]
    public async Task The_old_key_cannot_sign_once_its_replacement_has_started(int weeksLater)
    {
        var now = Replacement + (weeksLater * Week) + TimeSpan.FromHours(1);
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(now, Old, signed: now));
        Assert.Equal(ProofFailure.None, await TryAsync(now, New, signed: now));
    }

    [Fact]
    public async Task A_credential_from_before_the_replacement_works_until_it_expires()
    {
        var signed = Replacement - Week;
        var end = Replacement + (2 * Week);
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement, Old, signed));
        Assert.Equal(ProofFailure.None, await TryAsync(end - Tick, Old, signed));
        Assert.Equal(ProofFailure.NotValidNow, await TryAsync(end, Old, signed));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(12)]
    public async Task The_old_key_cannot_sign_an_earlier_date_and_a_longer_lifetime(int weeks)
    {
        foreach (var later in new[] { 0, 1, 2 })
            Assert.Equal(ProofFailure.NotValidNow, await TryAsync(Replacement + (later * Week), Old, Replacement - Week, weeks));
    }

    [Fact]
    public async Task The_change_is_at_the_exact_start_of_that_Monday()
    {
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement - Tick, Old, signed: Replacement - Tick));
        Assert.Equal(ProofFailure.NotValidNow, await TryAsync(Replacement - Tick, New, signed: Replacement));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement, Old, signed: Replacement));
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement, New, signed: Replacement));
    }

    [Fact]
    public async Task A_listed_replacement_changes_nothing_before_it_starts()
    {
        var now = TestKeys.Now;
        Assert.Equal(ProofFailure.None, await TryAsync(now, Old, signed: now));
        Assert.Equal(ProofFailure.NotValidNow, await TryAsync(now, New, signed: now));
    }

    [Fact]
    public async Task A_replacement_that_starts_midweek_takes_over_on_the_next_Monday()
    {
        var midweek = Make(42, Replacement + TimeSpan.FromDays(2));
        _site.Trust = Trust(2, midweek, Old);
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement + TimeSpan.FromDays(3), Old, signed: Replacement));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement + Week, Old, signed: Replacement + Week));
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement + Week, midweek, signed: Replacement + Week));
    }

    [Fact]
    public async Task With_three_certificates_each_week_has_only_its_own()
    {
        CertifiedKey[] keys = [Old, Make(43, Start + Week), Make(44, Start + (2 * Week))];
        foreach (var order in new[] { keys, [keys[2], keys[0], keys[1]] })
        {
            _site.Trust = Trust(3, order);
            for (var key = 0; key < 3; key++)
            {
                for (var week = 0; week < 3; week++)
                {
                    var expected = key == week ? ProofFailure.None : key < week ? ProofFailure.UntrustedIssuer : ProofFailure.NotValidNow;
                    Assert.Equal(expected, await TryAsync(Start + (2 * Week), keys[key], Start + (week * Week), weeks: 3));
                }
            }
        }
    }

    [Fact]
    public async Task An_older_key_does_not_come_back_when_the_current_certificate_ends()
    {
        _site.Trust = Trust(2, Old, Make(45, Start + Week, Start + (2 * Week)));
        var now = Start + (5 * Week);
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(now, Old, signed: now));
    }

    /// <summary>Whether the certificate lasts long enough is step 6 of section 7, and whether it was the current one is step 7.</summary>
    [Theory]
    [InlineData(2, 3 * 7 * 86400 - 1, ProofFailure.NotValidNow)] // Seconds from the date it was signed to the certificate's end.
    [InlineData(2, 3 * 7 * 86400, ProofFailure.UntrustedIssuer)]
    [InlineData(2, 0, ProofFailure.NotValidNow)]
    [InlineData(3, 4 * 7 * 86400 - 1, ProofFailure.NotValidNow)] // The credential's own end counts here, not the published lifetime.
    [InlineData(3, 4 * 7 * 86400, ProofFailure.UntrustedIssuer)]
    public async Task A_replaced_certificate_that_ends_too_soon_fails_for_that_first(int weeks, int end, ProofFailure expected)
    {
        var old = Make(50, Start, Replacement.AddSeconds(end));
        _site.Trust = Trust(2, old, New);
        Assert.Equal(expected, await TryAsync(Replacement, old, signed: Replacement, weeks));
    }

    [Fact]
    public async Task A_new_certificate_for_the_same_key_is_not_the_old_one()
    {
        var renewed = new CertifiedKey(Old.Key, await Certificates.CreateIssuerAsync(Old.Key, "Test issuer", Replacement, Replacement.AddYears(1)));
        _site.Trust = Trust(2, Old, renewed);
        Assert.Equal(ProofFailure.None, await TryAsync(Replacement, renewed, signed: Replacement));
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(Replacement, Old, signed: Replacement));
        Assert.Equal(ProofFailure.NotValidNow, await TryAsync(Replacement, renewed, signed: Replacement - Week));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(11)]
    [InlineData(12)]
    public async Task Only_the_published_lifetime_is_accepted(int published)
    {
        _site.Trust = Trust(published, Old);
        for (var weeks = 1; weeks <= 12; weeks++)
            Assert.Equal(weeks == published ? ProofFailure.None : ProofFailure.NotValidNow, await TryAsync(TestKeys.Now, Old, TestKeys.Now, weeks));
    }

    [Fact]
    public async Task Each_fact_is_checked_against_its_own_issuer()
    {
        var (otherOld, otherNew) = (Make(46, Start), Make(47, Start + Week));
        _site.Trust = new(
        [
            Issuer(Site.IssuerId, 2, [MdocClaim.AgeOver18], Old.CertificateDer, New.CertificateDer),
            Issuer("https://club.example", 4, [Site.Member], otherOld.CertificateDer, otherNew.CertificateDer),
        ], []);
        _site.Clock.Now = Start + Week;
        var policy = ProofPolicy.AllOf(MdocClaim.AgeOver18, Site.Member);

        async Task<ProofResult> SendAsync(int ageWeeks, CertifiedKey memberIssuer, DateTimeOffset memberSigned, int memberWeeks)
        {
            var asked = await _site.AskAsync(policy);
            var token = Asked.Token(
                ("f0", await asked.ProveAsync(issuer: Old, dates: ValidityPeriod.For(Start + Week, ageWeeks))),
                ("f1", await asked.ProveAsync(Site.Member, issuer: memberIssuer, dates: ValidityPeriod.For(memberSigned, memberWeeks))));
            return await _site.CompleteAsync(Asked.Code(await asked.SendAsync(token)), policy);
        }

        foreach (var good in new[] { await SendAsync(2, otherNew, Start + Week, 4), await SendAsync(2, otherOld, Start, 4) })
            Assert.Equal([new(MdocClaim.AgeOver18, Site.IssuerId), new(Site.Member, "https://club.example")], good.Facts);

        // Each has one thing wrong. The first two have the other issuer's lifetime.
        foreach (var (bad, expected) in new[]
        {
            (await SendAsync(4, otherNew, Start + Week, 4), ProofFailure.NotValidNow),
            (await SendAsync(2, otherNew, Start + Week, 2), ProofFailure.NotValidNow),
            (await SendAsync(2, otherOld, Start + Week, 4), ProofFailure.UntrustedIssuer),
        })
        {
            Assert.Equal(expected, bad.Failure);
            Assert.Empty(bad.Facts);
        }
    }

    public static TheoryData<string> BadDescriptions => ["same start", "same certificate", "not a certificate", "a site's", "lifetime 0", "lifetime 13"];

    /// <summary>A trust list or an issuer's text cannot hold these, but an app's own trust source can.</summary>
    [Theory, MemberData(nameof(BadDescriptions))]
    public async Task An_issuer_described_wrongly_proves_nothing(string problem)
    {
        var good = Old.CertificateDer;
        _site.Trust = new([problem switch
        {
            "same start" => Issuer(Site.IssuerId, 2, [MdocClaim.AgeOver18], good, Make(48, Start).CertificateDer),
            "same certificate" => Issuer(Site.IssuerId, 2, [MdocClaim.AgeOver18], good, good),
            "not a certificate" => Issuer(Site.IssuerId, 2, [MdocClaim.AgeOver18], good, [1, 2, 3]),
            "a site's" => Issuer(Site.IssuerId, 2, [MdocClaim.AgeOver18], good, await Certificates.CreateSiteAsync(TestKeys.Site, "shop.example", Replacement, Replacement.AddYears(1))),
            "lifetime 0" => Issuer(Site.IssuerId, 0, [MdocClaim.AgeOver18], good),
            "lifetime 13" => Issuer(Site.IssuerId, 13, [MdocClaim.AgeOver18], good),
            _ => throw new ArgumentException(problem),
        }], []);
        Assert.Equal(ProofFailure.TrustUnavailable, await TryAsync(TestKeys.Now, Old, TestKeys.Now));
    }

    [Fact]
    public async Task An_issuer_in_two_entries_proves_nothing_but_others_still_do()
    {
        var other = Make(49, Start);
        var now = Replacement + (7 * Week);
        Core.TrustedIssuer Entry(CertifiedKey key, MdocClaim claim) => Issuer(Site.IssuerId, 2, [claim], key.CertificateDer);
        foreach (var claim in new[] { MdocClaim.AgeOver18, Site.Member }) // The other entry may be for another fact.
        {
            foreach (var oldFirst in new[] { true, false })
            {
                Core.TrustedIssuer[] split = [Entry(Old, MdocClaim.AgeOver18), Entry(New, claim)];
                if (!oldFirst) Array.Reverse(split);
                _site.Trust = new([.. split, Issuer("https://other.example", 2, [MdocClaim.AgeOver18], other.CertificateDer)], []);
                Assert.Equal(ProofFailure.TrustUnavailable, await TryAsync(now, Old, signed: now));
                Assert.Equal(ProofFailure.None, await TryAsync(now, other, signed: now));
            }
        }
    }

    /// <summary>So a planned replacement must start on a later Monday.</summary>
    [Fact]
    public async Task A_replacement_that_starts_this_Monday_ends_what_the_old_key_signed_this_week()
    {
        var now = Replacement + TimeSpan.FromDays(3);
        _site.Trust = Trust(2, Old);
        Assert.Equal(ProofFailure.None, await TryAsync(now, Old, signed: now));
        _site.Trust = Trust(2, Old, New);
        Assert.Equal(ProofFailure.UntrustedIssuer, await TryAsync(now, Old, signed: now));
        Assert.Equal(ProofFailure.None, await TryAsync(now, Old, signed: now - Week));
    }
}
