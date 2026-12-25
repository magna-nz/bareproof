using System.Text;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;

namespace Bareproof.Core.Tests;

public class NewKeyTests
{
    private static readonly DateTimeOffset Monday = new(2027, 1, 4, 0, 0, 0, TimeSpan.Zero);

    private static byte[] Bytes(string text) => Convert.FromBase64String(text);

    [Theory]
    [InlineData(0, false, 0)]
    [InlineData(6.99, false, 0)]
    [InlineData(0, true, 7)]
    [InlineData(5, true, 7)] // Exactly 2 days before.
    [InlineData(5.01, true, 14)]
    [InlineData(6.99, true, 14)]
    public async Task Starts_on_the_right_monday(double daysIntoWeek, bool isReplacement, int startsAfterDays)
    {
        var clock = new TestClock(Monday.AddDays(daysIntoWeek));
        foreach (var key in new[] { await NewKey.ForIssuerAsync("Test", isReplacement, clock), await NewKey.ForSiteAsync("shop.example", isReplacement, clock) })
        {
            Assert.Equal(Monday.AddDays(startsAfterDays), key.StartsOn);
            var certificate = Certificates.Read(Bytes(key.Certificate));
            Assert.Equal((key.StartsOn, key.StartsOn.AddYears(1)), (certificate.NotBefore, certificate.NotAfter));
            Assert.Equal(new SoftwareSigningKey(Bytes(key.Key)).PublicKey, certificate.PublicKey);
        }
    }

    [Fact]
    public async Task Works_as_settings_and_a_replacement_takes_over_on_its_monday()
    {
        var clock = new TestClock(Monday);
        var (first, second) = (await NewKey.ForSiteAsync("shop.example", clock: clock), await NewKey.ForSiteAsync("shop.example", isReplacement: true, clock));
        var ring = new SecretKeyRing(new TextSecretSource(_ => $"{first.Key} {second.Key}"), "key", () => [Bytes(first.Certificate), Bytes(second.Certificate)]);
        var keys = await ring.GetAsync();
        Assert.Equal(Bytes(first.Certificate), keys.Current(second.StartsOn.AddSeconds(-1)).CertificateDer);
        Assert.Equal(Bytes(second.Certificate), keys.Current(second.StartsOn).CertificateDer);
    }

    [Fact]
    public async Task Is_new_every_time_and_prints_what_to_copy()
    {
        var (a, b) = (await NewKey.ForIssuerAsync("Test"), await NewKey.ForIssuerAsync("Test"));
        Assert.NotEqual(a.Key, b.Key);
        Assert.Contains("SECRET", a.ToString());
        foreach (var text in new[] { a.Key, a.Certificate }) Assert.Contains(text, a.ToString());
        Assert.Null(Certificates.Read(Bytes(a.Certificate)).Host);
        await Assert.ThrowsAsync<ArgumentException>(() => NewKey.ForIssuerAsync(""));
        await Assert.ThrowsAsync<ArgumentException>(() => NewKey.ForSiteAsync("https://shop.example"));
    }

    private static string Encode(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void An_issuers_text_is_read_back_as_it_was()
    {
        var issuer = new IssuerDescription("https://id.example", 3, [TestKeys.IssuerCertificate]);
        var read = IssuerDescription.Parse(issuer.ToText());
        Assert.Equal((issuer.IssuerId, issuer.LifetimeWeeks), (read.IssuerId, read.LifetimeWeeks));
        Assert.Equal(issuer.Certificates, read.Certificates);
        Assert.DoesNotContain(issuer.ToText(), char.IsWhiteSpace);
        Assert.DoesNotContain("\\u", Encoding.UTF8.GetString(Convert.FromBase64String(issuer.ToText()))); // Escapes would make it longer.
    }

    [Fact]
    public async Task An_issuers_text_must_be_allowed()
    {
        var certificate = Convert.ToBase64String(TestKeys.IssuerCertificate);
        var site = Convert.ToBase64String(await Certificates.CreateSiteAsync(TestKeys.Site, "shop.example", TestKeys.NotBefore, TestKeys.NotAfter));
        IssuerDescription.Parse(Encode($$"""{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["{{certificate}}"]}"""));
        foreach (var text in new[]
        {
            "", "not base64!", Encode("no"), Encode("[]"), Encode("{}"), new string('A', 2_000_000),
            Encode($$"""{"issuer_id":"http://id.example","lifetime_weeks":2,"certificates":["{{certificate}}"]}"""),
            Encode($$"""{"issuer_id":"https://id.example/","lifetime_weeks":2,"certificates":["{{certificate}}"]}"""),
            Encode($$"""{"issuer_id":"https://id.example","lifetime_weeks":13,"certificates":["{{certificate}}"]}"""),
            Encode("""{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":[]}"""),
            Encode("""{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["AAAA"]}"""),
            Encode($$"""{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["{{site}}"]}"""),
        })
        {
            Assert.DoesNotContain("Trust list", Assert.Throws<FormatException>(() => IssuerDescription.Parse(text)).Message);
        }
        Assert.Throws<FormatException>(() => new IssuerDescription("http://id.example", 2, [TestKeys.IssuerCertificate]).ToText());
        Assert.Throws<ArgumentNullException>(() => IssuerDescription.Parse(null!));
    }

    /// <summary>So after a leak, an issuer whose replacement has just started only removes the old key.</summary>
    [Fact]
    public async Task Two_keys_that_start_at_once_in_the_same_week_cannot_be_used_together()
    {
        static CertifiedKey Read(NewKey made) => new(new SoftwareSigningKey(Convert.FromBase64String(made.Key)), Convert.FromBase64String(made.Certificate));
        var clock = new TestClock(TestKeys.Now);
        var (first, second) = (Read(await NewKey.ForIssuerAsync("A", clock: clock)), Read(await NewKey.ForIssuerAsync("A", clock: clock)));
        Assert.Contains("start at the same time", Assert.Throws<FormatException>(() => new StaticKeyRing(first, second)).Message);
        _ = new StaticKeyRing(first, Read(await NewKey.ForIssuerAsync("A", isReplacement: true, clock)));
    }
}
