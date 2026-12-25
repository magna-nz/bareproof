using System.Text;
using System.Text.Json.Nodes;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

/// <summary>A correct trust list, for tests to use or spoil.</summary>
internal static class TestTrust
{
    public const string ListIssuer = "https://trust.example";
    public const string Type = "bareproof-trust-list+jwt";
    public static readonly SoftwareSigningKey Signer = new(Seed(20));
    public static readonly MdocClaim Member = new("example.club.1", "example.club.1", "member_v1");

    public static readonly byte[] OtherCertificate =
        Certificates.CreateIssuerAsync(new SoftwareSigningKey(Seed(21)), "Other", NotBefore, NotAfter).Result;
    public static readonly byte[] NextCertificate =
        Certificates.CreateIssuerAsync(Issuer, "Next", NotBefore.AddDays(7), NotAfter).Result;

    public static readonly TrustSnapshot Snapshot = new(
        [
            new TrustedIssuer(new IssuerDescription("https://id.example", 2, [IssuerCertificate, NextCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18, Member }),
            new TrustedIssuer(new IssuerDescription("https://other.example", 12, [OtherCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 }),
        ],
        [new WalletAttester("Example Wallet", Device.PublicKey)]);

    public static Task<string> Create(long sequence = 42, TrustSnapshot? content = null, DateTimeOffset? issuedAt = null, DateTimeOffset? expiresAt = null) =>
        TrustList.CreateAsync(Signer, ListIssuer, sequence, content ?? Snapshot, issuedAt ?? Now, expiresAt ?? Now.AddDays(7));

    public static Task<string> Sign(JsonObject claims, ISigningKey? signer = null, string type = Type) =>
        SignedJwt.CreateAsync(signer ?? Signer, type, [], claims);

    /// <summary>The claims of a correct list, as JSON.</summary>
    public static readonly string ClaimsJson = Encoding.UTF8.GetString(Base64Url.Decode(Create().Result.Split('.')[1]));
    public static JsonObject Claims() => JsonNode.Parse(ClaimsJson)!.AsObject();
}

public class TrustListTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private static TrustListContent Read(string jwt, DateTimeOffset? now = null) => TrustList.Read(jwt, TestTrust.Signer.PublicKey, TestTrust.ListIssuer, now ?? Now);
    private static MalformedTrustListException Refused(string jwt, DateTimeOffset? now = null) => Assert.Throws<MalformedTrustListException>(() => Read(jwt, now));

    /// <summary>Changes a correct list, signs it properly, and checks that it is refused for the stated reason.</summary>
    private static async Task AssertRefused(string problem, Action<JsonObject> change)
    {
        Read(await TestTrust.Sign(TestTrust.Claims())); // The control.
        var claims = TestTrust.Claims();
        change(claims);
        Assert.Contains(problem, Refused(await TestTrust.Sign(claims)).Message);
    }

    [Fact]
    public async Task Reads_what_it_writes()
    {
        var list = Read(await TestTrust.Create());
        Assert.Equal((42, Now.AddDays(7)), (list.Sequence, list.ExpiresAt));
        Assert.Equal(2, list.Snapshot.Issuers.Count);
        foreach (var (expected, actual) in TestTrust.Snapshot.Issuers.Zip(list.Snapshot.Issuers))
        {
            Assert.Equal((expected.Issuer.IssuerId, expected.Issuer.LifetimeWeeks), (actual.Issuer.IssuerId, actual.Issuer.LifetimeWeeks));
            Assert.Equal(expected.Issuer.Certificates, actual.Issuer.Certificates);
            Assert.True(actual.AllowedClaims.SetEquals(expected.AllowedClaims));
        }
        var attester = Assert.Single(list.Snapshot.WalletAttesters);
        Assert.Equal("Example Wallet", attester.Name);
        Assert.Equal(Device.PublicKey, attester.PublicKey);
    }

    [Fact]
    public async Task Writes_the_form_shown_in_section_11()
    {
        var header = StrictJson.ParseObject(Base64Url.Decode((await TestTrust.Create()).Split('.')[0]), 1000);
        Assert.Equal(TestTrust.Type, header.GetProperty("typ").GetString());

        var claims = TestTrust.Claims();
        Assert.Equal(["iss", "sequence", "iat", "exp", "issuers", "wallet_attesters"], claims.Select(p => p.Key));
        Assert.Equal((TestTrust.ListIssuer, 42, Now.ToUnixTimeSeconds(), Now.AddDays(7).ToUnixTimeSeconds()),
            ((string)claims["iss"]!, (int)claims["sequence"]!, (long)claims["iat"]!, (long)claims["exp"]!));
        var issuer = claims["issuers"]![0]!.AsObject();
        Assert.Equal(["issuer_id", "lifetime_weeks", "certificates", "facts"], issuer.Select(p => p.Key));
        Assert.Equal(Convert.ToBase64String(IssuerCertificate), (string)issuer["certificates"]![0]!);
        Assert.Equal("""{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18"}""", issuer["facts"]![0]!.ToJsonString());
        Assert.Equal(["name", "jwk"], claims["wallet_attesters"]![0]!.AsObject().Select(p => p.Key));
    }

    /// <summary>Written by hand from section 11, so that writer and reader cannot share a mistake.</summary>
    [Fact]
    public async Task Reads_a_list_written_by_hand()
    {
        var json = $$"""
            {"iss":"https://trust.example","sequence":0,"iat":{{Now.ToUnixTimeSeconds()}},"exp":{{Now.ToUnixTimeSeconds() + 60}},"unknown":{"a":[1]},
             "issuers":[{"issuer_id":"https://id.example","lifetime_weeks":2,"certificates":["{{Convert.ToBase64String(IssuerCertificate)}}"],"new":true,
               "facts":[{"doctype":"eu.europa.ec.av.1","namespace":"eu.europa.ec.av.1","element":"age_over_18"}]}]}
            """;
        var text = Base64Url.Encode("""{"typ":"bareproof-trust-list+jwt","alg":"ML-DSA-65"}"""u8) + "." + Base64Url.Encode(Encoding.UTF8.GetBytes(json));
        var list = Read($"{text}.{Base64Url.Encode(await TestTrust.Signer.SignAsync(Encoding.ASCII.GetBytes(text)))}");
        Assert.Equal(MdocClaim.AgeOver18, Assert.Single(Assert.Single(list.Snapshot.Issuers).AllowedClaims));
        Assert.Empty(list.Snapshot.WalletAttesters); // The wallet part is optional.
    }

    [Fact]
    public async Task An_empty_list_trusts_nobody() =>
        Assert.Empty(Read(await TestTrust.Create(content: new TrustSnapshot([], []))).Snapshot.Issuers);

    [Fact]
    public async Task Needs_the_pinned_signer_issuer_and_type()
    {
        var jwt = await TestTrust.Create();
        Assert.Throws<MalformedTrustListException>(() => TrustList.Read(jwt, Issuer.PublicKey, TestTrust.ListIssuer, Now));
        Assert.Throws<MalformedTrustListException>(() => TrustList.Read(jwt, [], TestTrust.ListIssuer, Now));
        Assert.Contains("another issuer", Assert.Throws<MalformedTrustListException>(() => TrustList.Read(jwt, TestTrust.Signer.PublicKey, "https://Trust.example", Now)).Message);
        Assert.Contains("signature", Refused(await TestTrust.Sign(TestTrust.Claims(), Issuer)).Message);
        Refused(await TestTrust.Sign(TestTrust.Claims(), type: "JWT"));
        Refused(await TestTrust.Sign(TestTrust.Claims(), type: "oauth-authz-req+jwt"));
        await AssertRefused("another issuer", c => c.Remove("iss"));
        await AssertRefused("another issuer", c => c["iss"] = 1);
        var noIssuer = TestTrust.Claims();
        noIssuer.Remove("iss");
        var unsaid = await TestTrust.Sign(noIssuer);
        Assert.Throws<MalformedTrustListException>(() => TrustList.Read(unsaid, TestTrust.Signer.PublicKey, null!, Now)); // Two missing names do not match.
    }

    [Fact]
    public async Task Ends_exactly_at_exp()
    {
        var jwt = await TestTrust.Create();
        Read(jwt, Now.AddDays(7) - Second);
        Assert.Contains("expired", Refused(jwt, Now.AddDays(7)).Message);
    }

    [Fact]
    public async Task May_be_dated_5_minutes_ahead_but_not_more()
    {
        var jwt = await TestTrust.Create();
        Read(jwt, Now.AddMinutes(-5));
        Assert.Contains("future", Refused(jwt, Now.AddMinutes(-5) - Second).Message);
    }

    [Theory]
    [InlineData("sequence", "-1", "negative")]
    [InlineData("sequence", "1.5", "sequence")]
    [InlineData("sequence", "\"42\"", "sequence")]
    [InlineData("sequence", "9223372036854775808", "sequence")]
    [InlineData("sequence", null, "sequence")]
    [InlineData("iat", null, "iat")]
    [InlineData("iat", "\"1\"", "iat")]
    [InlineData("iat", "-1", "iat")]
    [InlineData("exp", null, "exp")]
    [InlineData("exp", "true", "exp")]
    [InlineData("exp", "9223372036854775807", "exp")]
    [InlineData("exp", "1", "ends before")]
    [InlineData("issuers", null, "issuers")]
    [InlineData("issuers", "{}", "issuers")]
    [InlineData("issuers", "[1]", "issuer_id")]
    [InlineData("issuers", "[null]", "issuer_id")]
    [InlineData("wallet_attesters", "null", "wallet_attesters")]
    [InlineData("wallet_attesters", "{}", "wallet_attesters")]
    [InlineData("wallet_attesters", "[1]", "name")]
    public Task Refuses_a_bad_field(string name, string? value, string problem) => AssertRefused(problem, c => Set(c, name, value));

    private static void Set(JsonObject json, string name, string? value)
    {
        json.Remove(name);
        if (value is not null) json[name] = JsonNode.Parse(value);
    }

    [Fact]
    public async Task The_largest_sequence_is_allowed() => Assert.Equal(long.MaxValue, Read(await TestTrust.Create(long.MaxValue)).Sequence);

    [Theory]
    [InlineData("issuer_id", null, "issuer_id")]
    [InlineData("issuer_id", "1", "issuer_id")]
    [InlineData("issuer_id", "\"http://id.example\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://id.example/\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://id.example/path\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://id.example.\"", "issuer_id")] // The same host as without the dot.
    [InlineData("issuer_id", "\"https://id.example.:8443\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://id.example?a\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://id.example#a\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://user@id.example\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://ID.example\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://id.example:443\"", "issuer_id")]
    [InlineData("issuer_id", "\"https://idé.example\"", "issuer_id")]
    [InlineData("issuer_id", "\" https://id.example\"", "issuer_id")]
    [InlineData("issuer_id", "\"id.example\"", "issuer_id")]
    [InlineData("lifetime_weeks", null, "lifetime_weeks")]
    [InlineData("lifetime_weeks", "0", "lifetime_weeks")]
    [InlineData("lifetime_weeks", "13", "lifetime_weeks")]
    [InlineData("lifetime_weeks", "4294967298", "lifetime_weeks")] // 2, if cut to 32 bits.
    [InlineData("lifetime_weeks", "\"2\"", "lifetime_weeks")]
    [InlineData("certificates", null, "certificates is missing")]
    [InlineData("certificates", "[]", "has no certificate")]
    [InlineData("certificates", "\"x\"", "certificates is missing")]
    [InlineData("certificates", "[1]", "not text")]
    [InlineData("certificates", "[\"AAAA\"]", "valid certificate")]
    [InlineData("certificates", "[\"!\"]", "base64")]
    [InlineData("facts", null, "facts is missing")]
    [InlineData("facts", "[]", "has no facts")]
    [InlineData("facts", "[1]", "doctype")]
    public Task Refuses_a_bad_issuer_even_if_the_others_are_good(string name, string? value, string problem) =>
        AssertRefused(problem, c => Set(c["issuers"]![1]!.AsObject(), name, value));

    [Fact]
    public async Task An_issuer_id_may_have_a_port()
    {
        var claims = TestTrust.Claims();
        claims["issuers"]![1]!["issuer_id"] = "https://localhost:5001";
        Assert.Equal("https://localhost:5001", Read(await TestTrust.Sign(claims)).Snapshot.Issuers[1].Issuer.IssuerId);
    }

    [Fact]
    public async Task Refuses_bad_certificates_among_good_ones()
    {
        async Task Bad(string problem, params string[] certificates) => await AssertRefused(problem, c =>
            c["issuers"]![1]!["certificates"] = new JsonArray([.. certificates.Select(t => (JsonNode)t)]));

        var good = Convert.ToBase64String(OtherCertificateOf(0));
        await Bad("Certificate refused", good, Convert.ToBase64String(Flip(OtherCertificateOf(7), 500)));
        await Bad("same time", good, Convert.ToBase64String(await Certificates.CreateIssuerAsync(Device, "Twin", NotBefore, NotAfter)));
        await Bad("same time", good, good);
        await Bad("site", good, Convert.ToBase64String(await Certificates.CreateSiteAsync(Site, "shop.example", NotBefore.AddDays(-7), NotAfter)));
        await Bad("base64", good.Insert(4, " "));
        await Bad("base64", good + "\n");

        static byte[] OtherCertificateOf(int days) => Certificates.CreateIssuerAsync(Site, "Good", NotBefore.AddDays(days), NotAfter).Result;
    }

    [Fact]
    public Task Refuses_two_entries_for_one_issuer() =>
        AssertRefused("listed twice", c => c["issuers"]![1]!["issuer_id"] = "https://id.example");

    [Fact]
    public Task Refuses_one_certificate_under_two_issuers() =>
        AssertRefused("share a key", c => c["issuers"]![1]!["certificates"]!.AsArray().Add(Convert.ToBase64String(TestTrust.NextCertificate)));

    /// <summary>The certificate is not signed over, so a holder could swap one issuer's for the other's.</summary>
    [Fact]
    public async Task Refuses_one_key_under_two_issuers_even_with_different_certificates()
    {
        var other = await Certificates.CreateIssuerAsync(Issuer, "Someone else", NotBefore.AddDays(70), NotAfter);
        await AssertRefused("share a key", c => c["issuers"]![1]!["certificates"]!.AsArray().Add(Convert.ToBase64String(other)));
    }

    [Theory]
    [InlineData("doctype", null)]
    [InlineData("doctype", "")]
    [InlineData("doctype", "a b")]
    [InlineData("namespace", null)]
    [InlineData("namespace", "x\n")]
    [InlineData("element", null)]
    [InlineData("element", " ")]
    [InlineData("element", "a\u0000")]
    public Task Refuses_a_bad_fact(string name, string? value) =>
        AssertRefused(name, c => Set(c["issuers"]![0]!["facts"]![1]!.AsObject(), name, value is null ? null : JsonValue.Create(value).ToJsonString()));

    [Fact]
    public async Task Names_have_at_most_255_characters()
    {
        var claims = TestTrust.Claims();
        claims["issuers"]![1]!["facts"]![0] = new JsonObject { ["doctype"] = "a", ["namespace"] = "b", ["element"] = new string('c', 255) };
        Read(await TestTrust.Sign(claims));
        claims["issuers"]![1]!["facts"]![0]!["element"] = new string('c', 256);
        Refused(await TestTrust.Sign(claims));
    }

    [Theory]
    [InlineData("eu.europa.ec.av.1", "age_over_01", true)]
    [InlineData("eu.europa.ec.av.1", "age_over_99", true)]
    [InlineData("eu.europa.ec.av.1", "age_over_00", false)]
    [InlineData("eu.europa.ec.av.1", "age_over_1", false)]
    [InlineData("eu.europa.ec.av.1", "age_over_100", false)]
    [InlineData("eu.europa.ec.av.1", "age_over_1٣", false)] // An Arabic digit.
    [InlineData("eu.europa.ec.av.1", "age_under_18", false)]
    [InlineData("eu.europa.ec.av.1", "name", false)]
    [InlineData("example.other", "age_over_18", false)]
    public async Task The_eu_document_type_has_only_age_facts(string ns, string element, bool allowed)
    {
        var claims = TestTrust.Claims();
        claims["issuers"]![1]!["facts"]![0] = new JsonObject { ["doctype"] = "eu.europa.ec.av.1", ["namespace"] = ns, ["element"] = element };
        var jwt = await TestTrust.Sign(claims);
        if (allowed) Read(jwt);
        else Assert.Contains("EU age", Refused(jwt).Message);
    }

    [Theory]
    [InlineData("eu.europa.ec.av", "x", "anything")]
    [InlineData("eu.europa.ec.av.2", "eu.europa.ec.av.2", "age_over_18")]
    [InlineData("x.y", "eu.europa.ec.av.1", "age_over_18")]
    [InlineData("x.y", "eu.europa.ec.av", "age_over_18")]
    public Task Names_kept_for_the_EU_are_refused(string docType, string ns, string element) => AssertRefused("EU age", c =>
        c["issuers"]![1]!["facts"]![0] = new JsonObject { ["doctype"] = docType, ["namespace"] = ns, ["element"] = element });

    [Fact]
    public async Task A_name_that_only_looks_like_the_EU_one_is_fine()
    {
        var claims = TestTrust.Claims();
        claims["issuers"]![1]!["facts"]![0] = new JsonObject { ["doctype"] = "eu.europa.ec.avx.1", ["namespace"] = "eu.europa.ec.avx.1", ["element"] = "a" };
        Read(await TestTrust.Sign(claims));
    }

    [Fact]
    public Task Refuses_the_same_fact_twice() => AssertRefused("fact is listed twice", c =>
        c["issuers"]![0]!["facts"]!.AsArray().Add(c["issuers"]![0]!["facts"]![0]!.DeepClone()));

    [Fact]
    public async Task Refuses_a_bad_wallet_maker()
    {
        await AssertRefused("name", c => c["wallet_attesters"]![0]!["name"] = "");
        await AssertRefused("no key", c => c["wallet_attesters"]![0]!.AsObject().Remove("jwk"));
        await AssertRefused("private", c => c["wallet_attesters"]![0]!["jwk"]!["priv"] = "AAAA");
        await AssertRefused("ML-DSA-65", c => c["wallet_attesters"]![0]!["jwk"]!["kty"] = "EC");
        await AssertRefused("key is listed twice", c => c["wallet_attesters"]!.AsArray().Add(c["wallet_attesters"]![0]!.DeepClone()));
    }

    [Fact]
    public async Task Refuses_every_kind_of_damage()
    {
        var jwt = await TestTrust.Create(content: new TrustSnapshot([], []));
        for (var length = 0; length < jwt.Length; length += length < 400 ? 1 : 37) Refused(jwt[..length]);
        foreach (var extra in new[] { ".", "A", "\n", "=" }) Refused(jwt + extra);
        Refused(null!);

        var parts = jwt.Split('.');
        foreach (var part in new[] { 0, 1, 2 })
        {
            var data = Base64Url.Decode(parts[part]);
            for (var i = 0; i < data.Length; i += part == 2 ? 53 : 1)
            {
                string[] changed = [.. parts];
                changed[part] = Base64Url.Encode(Flip(data, i, i % 8));
                Refused(string.Join('.', changed));
            }
        }
    }

    [Fact]
    public async Task Limits_the_size()
    {
        var claims = TestTrust.Claims();
        claims["issuers"] = new JsonArray();
        claims["padding"] = "";
        var length = (await TestTrust.Sign(claims)).Length;
        claims["padding"] = new string('a', (4 * 1024 * 1024 - length) / 4 * 3); // Base64 makes four characters of three.
        var largest = await TestTrust.Sign(claims);
        Assert.InRange(largest.Length, 4 * 1024 * 1024 - 4, 4 * 1024 * 1024);
        Read(largest);
        claims["padding"] += "aaaaaa";
        Refused(await TestTrust.Sign(claims));
    }

    [Fact]
    public async Task Does_not_write_a_list_that_readers_would_refuse()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => TestTrust.Create(sequence: -1));
        await Assert.ThrowsAsync<ArgumentException>(() => TestTrust.Create(expiresAt: Now));
        await Assert.ThrowsAsync<ArgumentException>(() => TrustList.CreateAsync(TestTrust.Signer, "", 1, TestTrust.Snapshot, Now, Now.AddDays(1)));
        var bad = new TrustedIssuer(new IssuerDescription("http://id.example", 2, [IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 });
        await Assert.ThrowsAsync<ArgumentException>(() => TestTrust.Create(content: new TrustSnapshot([bad], [])));
        await Assert.ThrowsAsync<ArgumentException>(() => TestTrust.Create(content: new TrustSnapshot([], [new WalletAttester("x", [1])])));
    }

    [Fact]
    public async Task What_was_read_cannot_be_changed()
    {
        var snapshot = Read(await TestTrust.Create()).Snapshot;
        Assert.Throws<NotSupportedException>(() => ((IList<TrustedIssuer>)snapshot.Issuers).Clear());
        Assert.Throws<NotSupportedException>(() => ((ICollection<MdocClaim>)snapshot.Issuers[0].AllowedClaims).Add(new("a", "b", "c")));
    }

    [Fact]
    public async Task A_static_source_refuses_one_key_under_two_issuers()
    {
        var other = await Certificates.CreateIssuerAsync(Issuer, "Someone else", NotBefore.AddDays(70), NotAfter);
        TrustedIssuer With(string id, params byte[][] certificates) => new(new IssuerDescription(id, 2, certificates), new HashSet<MdocClaim> { MdocClaim.AgeOver18 });
        _ = new StaticTrustSource(new TrustSnapshot([With("https://a.example", IssuerCertificate, other)], []));
        Assert.Throws<ArgumentException>(() => new StaticTrustSource(new TrustSnapshot([With("https://a.example", IssuerCertificate), With("https://b.example", other)], [])));
    }

    [Fact]
    public void A_static_source_refuses_one_issuer_in_two_entries()
    {
        static TrustedIssuer With(byte[] certificate, MdocClaim claim) => new(new IssuerDescription("https://a.example", 2, [certificate]), new HashSet<MdocClaim> { claim });
        foreach (var claim in new[] { MdocClaim.AgeOver18, TestTrust.Member })
        {
            var twice = new TrustSnapshot([With(IssuerCertificate, MdocClaim.AgeOver18), With(TestTrust.OtherCertificate, claim)], []);
            Assert.Contains("listed twice", Assert.Throws<ArgumentException>(() => new StaticTrustSource(twice)).Message);
        }
    }

    [Fact]
    public async Task Later_changes_to_the_lists_given_do_not_reach_a_static_source()
    {
        var certificates = new List<byte[]> { IssuerCertificate };
        var claims = new HashSet<MdocClaim> { MdocClaim.AgeOver18 };
        var issuers = new List<TrustedIssuer> { new(new IssuerDescription("https://a.example", 2, certificates), claims) };
        var source = new StaticTrustSource(new TrustSnapshot(issuers, []));
        certificates.Add(TestTrust.OtherCertificate);
        claims.Add(TestTrust.Member);
        issuers.Add(new(new IssuerDescription("https://a.example", 4, [TestTrust.OtherCertificate]), claims));

        var issuer = Assert.Single((await source.GetAsync()).Issuers);
        Assert.Equal(IssuerCertificate, Assert.Single(issuer.Issuer.Certificates));
        Assert.Equal(MdocClaim.AgeOver18, Assert.Single(issuer.AllowedClaims));
    }

    [Fact]
    public void An_issuer_could_have_issued_only_what_its_description_says()
    {
        var issuer = new IssuerDescription("https://a.example", 2, [IssuerCertificate]);
        var dates = Mdoc.ValidityPeriod.For(NotBefore.AddDays(14), 2);
        Assert.True(issuer.CouldHaveIssued(IssuerCertificate, dates));
        Assert.False(issuer.CouldHaveIssued(TestTrust.OtherCertificate, dates));
        Assert.False((issuer with { LifetimeWeeks = 1 }).CouldHaveIssued(IssuerCertificate, dates));
        Assert.False((issuer with { LifetimeWeeks = 3 }).CouldHaveIssued(IssuerCertificate, dates));
        Assert.False(issuer.CouldHaveIssued(IssuerCertificate, Mdoc.ValidityPeriod.For(NotBefore.AddDays(-7), 2)));
        Assert.False(issuer.CouldHaveIssued(IssuerCertificate, Mdoc.ValidityPeriod.For(NotAfter.AddDays(-7), 2)));
    }

    [Fact]
    public async Task A_static_source_gives_its_list()
    {
        var given = await new StaticTrustSource(TestTrust.Snapshot).GetAsync();
        Assert.Equivalent(TestTrust.Snapshot, given, strict: true);
        Assert.Throws<ArgumentNullException>(() => new StaticTrustSource(null!));
    }
}
