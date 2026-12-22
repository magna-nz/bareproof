using Bareproof.Core.Crypto;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

/// <summary>Section 4: which certificate is current, across Mondays.</summary>
public class CurrentCertificateTests
{
    private static readonly DateTimeOffset Monday = NotBefore;
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private static byte[] Certificate(DateTimeOffset start) => Certificates.CreateIssuerAsync(Issuer, "Test", start, start.AddYears(1)).Result;
    private static IssuerDescription Describe(params byte[][] certificates) => new("https://id.example", 2, certificates);

    private static readonly byte[] Old = Certificate(Monday.AddDays(-70)), Present = Certificate(Monday), Future = Certificate(Monday.AddDays(7));

    [Fact]
    public void The_switch_happens_exactly_on_monday()
    {
        var issuer = Describe(Old, Present, Future);
        Assert.Same(Old, issuer.CurrentCertificate(Monday - Second));
        Assert.Same(Present, issuer.CurrentCertificate(Monday));
        Assert.Same(Present, issuer.CurrentCertificate(Monday.AddDays(7) - Second));
        Assert.Same(Future, issuer.CurrentCertificate(Monday.AddDays(7)));
    }

    [Fact]
    public void The_order_does_not_matter()
    {
        foreach (var order in new[] { new[] { Old, Present, Future }, [Future, Present, Old], [Present, Future, Old], [Future, Old, Present] })
            Assert.Same(Present, Describe(order).CurrentCertificate(Now));
    }

    [Fact]
    public void One_that_starts_during_the_week_waits_until_the_next_monday()
    {
        var midweek = Certificate(Monday + Second);
        var issuer = Describe(Old, midweek);
        Assert.Same(Old, issuer.CurrentCertificate(Now));
        Assert.Same(Old, issuer.CurrentCertificate(Monday.AddDays(7) - Second));
        Assert.Same(midweek, issuer.CurrentCertificate(Monday.AddDays(7)));
    }

    [Fact]
    public void There_may_be_none()
    {
        Assert.Null(Describe().CurrentCertificate(Now));
        Assert.Null(Describe(Future).CurrentCertificate(Now));
        Assert.Null(Describe(Certificate(Monday + Second)).CurrentCertificate(Now));
    }

    /// <summary>Going back to an older one would let an issuer choose, and so tag users.</summary>
    [Fact]
    public async Task One_that_has_ended_still_counts()
    {
        var ended = await Certificates.CreateIssuerAsync(Issuer, "Test", Monday, Monday.AddHours(1));
        Assert.Same(ended, Describe(Old, ended).CurrentCertificate(Now));
    }

    [Fact]
    public void Two_may_not_start_together_even_in_the_future()
    {
        Assert.Throws<FormatException>(() => Describe(Present, Certificate(Monday)).CurrentCertificate(Now));
        Assert.Throws<FormatException>(() => Describe(Present, Present).CurrentCertificate(Now));
        Assert.Throws<FormatException>(() => Describe(Present, Future, Certificate(Monday.AddDays(7))).CurrentCertificate(Now));
        Assert.Throws<FormatException>(() => Describe(Old, Certificate(Monday.AddDays(-70)), Present).CurrentCertificate(Now));
    }

    [Fact]
    public async Task Every_certificate_must_be_an_issuers()
    {
        Assert.Throws<FormatException>(() => Describe(Present, [1, 2, 3]).CurrentCertificate(Now));
        Assert.Throws<FormatException>(() => Describe(Present, Flip(Future, 200)).CurrentCertificate(Now));
        var site = await Certificates.CreateSiteAsync(Site, "shop.example", Monday.AddDays(-7), NotAfter);
        Assert.Throws<FormatException>(() => Describe(Present, site).CurrentCertificate(Now));
    }
}
