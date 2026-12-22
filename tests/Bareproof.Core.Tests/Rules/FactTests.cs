using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

public class FactTests
{
    private static Fact Define(string id = "local_adult", int version = 1, string docType = "example.city.facts.1", string name = "Adult resident") =>
        Fact.Define(id, version, docType, name, True);

    [Fact]
    public void Age_18_is_the_eu_fact()
    {
        var fact = Fact.AgeAtLeast(18);
        Assert.Equal(MdocClaim.AgeOver18, fact.Claim);
        Assert.Equal("age_over_18", fact.Id);
        Assert.Equal("Over 18", fact.Name);
        Assert.Equal(Rule.AgeAtLeast("birth_date", 18).Canonical(), fact.Rule.Canonical());
    }

    [Fact]
    public void Every_age_has_two_digits_and_its_own_rule()
    {
        for (var years = 1; years <= 99; years++)
        {
            var fact = Fact.AgeAtLeast(years);
            Assert.Equal("age_over_" + (years < 10 ? "0" : "") + years, fact.Claim.Element);
            Assert.Equal(fact.Claim.Element, fact.Id);
            Assert.Equal($"{{\"rule\":\"age_at_least\",\"attribute\":\"birth_date\",\"years\":{years}}}", fact.Rule.Canonical());
        }
        foreach (var years in new[] { int.MinValue, -1, 0, 100, 118, int.MaxValue })
            Assert.Throws<ArgumentOutOfRangeException>(() => Fact.AgeAtLeast(years));
    }

    [Fact]
    public void Your_own_fact_is_named_by_id_and_version()
    {
        var fact = Fact.Define("local_adult", 12, "example.city.facts.1", "Adult resident", True);
        Assert.Equal(new MdocClaim("example.city.facts.1", "example.city.facts.1", "local_adult_v12"), fact.Claim);
        Assert.Equal("local_adult_v12", fact.Id);
        Assert.Equal("Adult resident", fact.Name);
        Assert.Same(True, fact.Rule);
    }

    [Fact]
    public void Ids()
    {
        foreach (var id in new[] { "a", "a1", "a_", new string('a', 39), new string('a', 40), "age_over_18" }) Assert.Equal(id + "_v1", Define(id: id).Id);
        foreach (var id in new[] { "", new string('a', 41), "1a", "_a", "A", "aB", "a-b", "a.b", "a b", "a\n", "é", "aé" })
            Assert.Throws<ArgumentException>(() => Define(id: id));
    }

    [Theory]
    [InlineData(1, true)] [InlineData(2, true)] [InlineData(9998, true)] [InlineData(9999, true)]
    [InlineData(0, false)] [InlineData(-1, false)] [InlineData(10000, false)] [InlineData(int.MinValue, false)] [InlineData(int.MaxValue, false)]
    public void Versions(int version, bool allowed)
    {
        if (allowed) Assert.Equal($"local_adult_v{version}", Define(version: version).Id);
        else Assert.Throws<ArgumentOutOfRangeException>(() => Define(version: version));
    }

    [Fact]
    public void Document_types()
    {
        string OfLength(int length) => "a." + new string('b', length - 2);
        foreach (var docType in new[] { "a.b", "a.1", OfLength(4), OfLength(99), OfLength(100), "org.my-library.member.2", "eu.europa.ec.avx.1", "eu.europa.ec.eudi.pid.1" })
            Assert.Equal((docType, docType), (Define(docType: docType).Claim.DocType, Define(docType: docType).Claim.Namespace));
        foreach (var docType in new[]
        {
            "", "ab", "a.", ".a", "abc", OfLength(101), "a..b", ".a.b", "a.b.", "Example.city", "example.City", "1a.b", "-a.b", "a-.b", "a.-b", "a.b-",
            "a_b.c", "a b.c", "a.b\n", "a.é", "a/b.c", "https://a.b",
        })
            Assert.Throws<ArgumentException>(() => Define(docType: docType));
    }

    [Theory]
    [InlineData("eu.europa.ec.av.1")]
    [InlineData("eu.europa.ec.av")]
    [InlineData("eu.europa.ec.av.2")] // A later version of the same proof.
    [InlineData("eu.europa.ec.av.1.x")]
    [InlineData("EU.europa.ec.av.1")]
    [InlineData("eu.europa.ec.av.1 ")]
    public void Eu_age_proofs_cannot_be_redefined(string docType) => Assert.Throws<ArgumentException>(() => Define(docType: docType));

    [Fact]
    public void Names()
    {
        foreach (var name in new[] { "x", new string('x', 63), new string('x', 64), "Tāmaki Makaurau (18+)", "市民", "Ok 😀" }) Assert.Equal(name, Define(name: name).Name);
        foreach (var name in new[]
        {
            "", new string('x', 65), " ", "\u00a0", "a\nb", "a\tb", "a\0", "a\u007f", "a\u0085", "a\u2028b", "a\u2029b", "a\ue000",
            "a\u202eb", "a\u200bb", "a\u2066b", "\ud800", "a\udc00", "a\u0378", // Text direction, invisible, half a pair, unassigned.
        })
            Assert.Throws<ArgumentException>(() => Define(name: name));
    }

    [Fact]
    public void Nulls()
    {
        Assert.Throws<ArgumentNullException>(() => Define(id: null!));
        Assert.Throws<ArgumentNullException>(() => Define(docType: null!));
        Assert.Throws<ArgumentNullException>(() => Define(name: null!));
        Assert.Throws<ArgumentNullException>(() => Fact.Define("a", 1, "a.b", "x", null!));
    }
}
