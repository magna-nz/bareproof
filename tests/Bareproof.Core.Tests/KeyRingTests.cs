using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class KeyRingTests
{
    private static readonly DateTimeOffset Monday = NotBefore;
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private static readonly byte[] OldSeed = Seed(11), PresentSeed = Seed(12), FutureSeed = Seed(13);
    private static readonly byte[] Old = Certificate(OldSeed, Monday.AddDays(-70)), Present = Certificate(PresentSeed, Monday), Future = Certificate(FutureSeed, Monday.AddDays(7));

    private readonly FakeSecrets _secrets = new();
    private IReadOnlyList<byte[]> _certificates = [Old, Present, Future];

    private static byte[] Certificate(byte[] seed, DateTimeOffset start) =>
        Certificates.CreateIssuerAsync(new SoftwareSigningKey(seed), "Test", start, start.AddYears(1)).Result;

    private SecretKeyRing Ring() => new(_secrets, "signing", () => _certificates);

    private static void AssertSignsFor(byte[] certificate, CertifiedKey key)
    {
        Assert.Equal(certificate, key.CertificateDer);
        Assert.True(MlDsa.Verify(Certificates.Read(certificate).PublicKey, [1, 2], key.Key.SignAsync([1, 2]).Result));
    }

    [Fact]
    public async Task Rotates_on_monday_without_a_restart()
    {
        _secrets.Give(FutureSeed, PresentSeed, OldSeed); // Newest first, as a store gives them.
        var keys = await Ring().GetAsync();
        Assert.Equal([Old, Present, Future], keys.Keys.Select(k => k.CertificateDer));
        Assert.Empty(keys.RetiredCertificates);
        AssertSignsFor(Old, keys.Current(Monday - Second));
        AssertSignsFor(Present, keys.Current(Monday));
        AssertSignsFor(Present, keys.Current(Monday.AddDays(7) - Second));
        AssertSignsFor(Future, keys.Current(Monday.AddDays(7)));
    }

    [Fact]
    public async Task Certificates_without_a_seed_are_retired()
    {
        _secrets.Give(PresentSeed);
        var keys = await Ring().GetAsync();
        Assert.Equal([Present], keys.Keys.Select(k => k.CertificateDer));
        Assert.Equal([Old, Future], keys.RetiredCertificates);
        AssertSignsFor(Present, keys.Current(Now));
    }

    /// <summary>Another key would make credentials that wallets refuse, or let an issuer tag users.</summary>
    [Fact]
    public async Task Never_falls_back_when_the_current_key_is_missing()
    {
        _secrets.Give(OldSeed, FutureSeed);
        var keys = await Ring().GetAsync();
        AssertSignsFor(Old, keys.Current(Monday - Second)); // The control.
        Assert.Contains("missing", Assert.Throws<InvalidOperationException>(() => keys.Current(Monday)).Message);
        AssertSignsFor(Future, keys.Current(Monday.AddDays(7)));
    }

    [Fact]
    public async Task Seeds_without_a_certificate_are_ignored()
    {
        _secrets.Give(Seed(99), PresentSeed);
        _certificates = [Present];
        var keys = await Ring().GetAsync();
        Assert.Single(keys.Keys);
        AssertSignsFor(Present, keys.Current(Now));

        _certificates = [];
        var none = await Ring().GetAsync();
        Assert.Empty(none.Keys);
        Assert.Throws<InvalidOperationException>(() => none.Current(Now));
    }

    [Fact]
    public async Task One_seed_can_have_two_certificates_and_be_listed_twice()
    {
        var renewed = Certificate(PresentSeed, Monday.AddDays(7));
        _secrets.Give(PresentSeed, PresentSeed);
        _certificates = [Present, renewed];
        var keys = await Ring().GetAsync();
        Assert.Equal(2, keys.Keys.Count);
        AssertSignsFor(Present, keys.Current(Now));
        AssertSignsFor(renewed, keys.Current(Monday.AddDays(7)));
    }

    [Fact]
    public async Task Keys_are_made_again_only_when_something_changed()
    {
        _secrets.Answer = (_, _) => Task.FromResult<IReadOnlyList<byte[]>>([[.. PresentSeed], [.. OldSeed]]); // New arrays each time, as from a cache.
        var ring = Ring();
        var first = await ring.GetAsync();
        for (var i = 0; i < 10; i++)
        {
            _certificates = [.. _certificates.Select(c => (byte[])[.. c])];
            Assert.Same(first, await ring.GetAsync());
        }

        _secrets.Give(FutureSeed, PresentSeed, OldSeed);
        var withFuture = await ring.GetAsync();
        Assert.Equal(3, withFuture.Keys.Count);
        _certificates = [Present, Future];
        Assert.Equal(2, (await ring.GetAsync()).Keys.Count);
        _secrets.Give(PresentSeed);
        Assert.Single((await ring.GetAsync()).Keys);
        Assert.Equal(2, first.Keys.Count); // A set already handed out does not change.
    }

    [Fact]
    public async Task Parallel_callers_get_the_same_keys()
    {
        _secrets.Give(PresentSeed);
        var ring = Ring();
        var sets = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(async () => await ring.GetAsync())));
        Assert.All(sets, s => Assert.Same(sets[0], s));
    }

    [Fact]
    public async Task Changing_the_callers_arrays_does_not_change_the_keys()
    {
        byte[] seed = [.. PresentSeed], certificate = [.. Present];
        _secrets.Answer = (_, _) => Task.FromResult<IReadOnlyList<byte[]>>([seed]);
        _certificates = [certificate];
        var keys = await Ring().GetAsync();
        Array.Clear(seed);
        Array.Clear(certificate);
        AssertSignsFor(Present, keys.Current(Now));
    }

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(44)] // The base64 text of a seed, stored by mistake.
    public async Task A_secret_that_is_not_a_seed_is_refused_without_showing_it(int size)
    {
        byte[] bad = [.. Enumerable.Repeat((byte)'k', size)];
        _secrets.Give(PresentSeed, bad);
        var error = await Assert.ThrowsAsync<SecretUnavailableException>(async () => await Ring().GetAsync());
        Assert.Contains("'signing'", error.Message);
        Assert.DoesNotContain("kkk", error.ToString());
        Assert.DoesNotContain(Convert.ToHexString(bad)[..20], error.ToString());
    }

    [Fact]
    public async Task Problems_are_passed_on_and_not_remembered()
    {
        var ring = Ring();
        _secrets.Fail();
        await Assert.ThrowsAsync<SecretUnavailableException>(async () => await ring.GetAsync());
        _secrets.Give(PresentSeed);
        foreach (var bad in new byte[][][] { [Present, [1]], [Present, Certificate(OldSeed, Monday)] })
        {
            _certificates = bad;
            await Assert.ThrowsAsync<FormatException>(async () => await ring.GetAsync());
        }
        _certificates = [Present];
        AssertSignsFor(Present, (await ring.GetAsync()).Current(Now));
    }

    [Fact]
    public async Task Works_for_a_sites_certificate_too()
    {
        var certificate = await Certificates.CreateSiteAsync(Site, "shop.example", NotBefore, NotAfter);
        _secrets.Give(SiteSeed);
        _certificates = [certificate];
        AssertSignsFor(certificate, (await Ring().GetAsync()).Current(Now));
    }

    [Fact]
    public async Task Printing_keys_shows_no_seed()
    {
        _secrets.Give(PresentSeed);
        var ring = Ring();
        var keys = await ring.GetAsync();
        foreach (var text in new[] { ring.ToString()!, keys.ToString(), keys.Keys[0].ToString(), keys.Keys[0].Key.ToString()! })
        {
            Assert.DoesNotContain(Convert.ToHexString(PresentSeed), text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(PresentSeed), text);
        }
    }

    [Fact]
    public async Task A_static_ring_gives_the_keys_it_was_given()
    {
        CertifiedKey[] given = [CertifiedIssuer];
        var ring = new StaticKeyRing(given);
        given[0] = null!;
        var keys = await ring.GetAsync();
        Assert.Same(CertifiedIssuer, keys.Current(Now));
        Assert.Empty(keys.RetiredCertificates);
    }

    [Fact]
    public void A_static_ring_refuses_bad_keys()
    {
        Assert.Throws<ArgumentException>(() => new StaticKeyRing());
        Assert.Throws<ArgumentException>(() => new StaticKeyRing(new CertifiedKey(Device, IssuerCertificate)));
        Assert.Throws<FormatException>(() => new StaticKeyRing(new CertifiedKey(Issuer, [1])));
        Assert.Throws<FormatException>(() => new StaticKeyRing(CertifiedIssuer, CertifiedIssuer));
    }

    [Fact]
    public void Current_refuses_a_bad_set()
    {
        Assert.Same(CertifiedIssuer, new KeySet([CertifiedIssuer], []).Current(Now)); // The control.
        void Refused(KeySet keys, DateTimeOffset? now = null) => Assert.Throws<InvalidOperationException>(() => keys.Current(now ?? Now));
        Refused(new KeySet([], []));
        Refused(new KeySet([CertifiedIssuer], []), NotBefore - Second); // Not started.
        Refused(new KeySet([new CertifiedKey(Device, IssuerCertificate)], []));
        Refused(new KeySet([CertifiedIssuer], [Present])); // They start together.
        Refused(new KeySet([CertifiedIssuer], [[1]]));
    }

    [Fact]
    public void The_ring_needs_all_its_parts()
    {
        Assert.Throws<ArgumentNullException>(() => new SecretKeyRing(null!, "a", () => []));
        Assert.Throws<ArgumentException>(() => new SecretKeyRing(_secrets, "", () => []));
        Assert.Throws<ArgumentNullException>(() => new SecretKeyRing(_secrets, "a", null!));
    }

    /// <summary>A new key added to the store while running, through the cache, as an app would use it.</summary>
    [Fact]
    public async Task A_new_key_arrives_through_the_cache_and_takes_over()
    {
        var clock = new TestClock(Monday.AddDays(2));
        _secrets.Give(PresentSeed);
        _certificates = [Present];
        var ring = new SecretKeyRing(new CachedSecretSource(_secrets, clock: clock), "signing", () => _certificates);
        AssertSignsFor(Present, (await ring.GetAsync()).Current(clock.Now));

        _secrets.Give(FutureSeed, PresentSeed);
        _certificates = [Present, Future];
        clock.Now = Monday.AddDays(7) - Second;
        AssertSignsFor(Present, (await ring.GetAsync()).Current(clock.Now));
        clock.Now += Second;
        AssertSignsFor(Future, (await ring.GetAsync()).Current(clock.Now));
    }
}
