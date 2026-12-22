using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Jose;
using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

public class RuleJsonTests
{
    private const long MaxNumber = 9_007_199_254_740_991; // 2^53 - 1

    /// <summary>
    /// The published form. It is permanent: if this test fails, the code is wrong, not the test.
    /// The fingerprints were made with Python's json and hashlib. Node's JSON.stringify gives the same, except for
    /// the two numbers over 2^53, which JavaScript cannot hold.
    /// </summary>
    private static readonly (Rule Rule, string Json, string Fingerprint)[] Published =
    [
        (Rule.AgeAtLeast("birth_date", 18), """{"rule":"age_at_least","attribute":"birth_date","years":18}""",
            "38b94098f888da6f519dd7dd4c838909a7cca5e15a7359a02b2ab58953c5a2e2"),
        (Rule.AgeUnder("birth_date", 130), """{"rule":"age_under","attribute":"birth_date","years":130}""",
            "e34a169c4e49e57be3621e34f0f4e5fa4a6ef1b34d72fb77ec16cef607c54242"),
        (Rule.IsTrue("member"), """{"rule":"is_true","attribute":"member"}""",
            "49db9f0311093b93648105fa6bd98b9496e75e870cf0035a1c5401b9def71240"),
        (Rule.Equal("city", "Wellington"), """{"rule":"equal","attribute":"city","value":"Wellington"}""",
            "152e89347822cc6f449765fe0f6b503458a01ea99a74e44a6bb0770148e6fc04"),
        (Rule.OneOf("city", "Wellington", "Auckland"), """{"rule":"one_of","attribute":"city","values":["Auckland","Wellington"]}""",
            "d037dad924b10d1bc2a1d43e07f0e60e705cc009a98f7cb0c272c395981afa22"),
        (Rule.AtLeast("points", -MaxNumber), """{"rule":"at_least","attribute":"points","minimum":-9007199254740991}""",
            "ffbd1977f83f0f8c3c68d4b1d84cd0bca5efaacad3fe126957f106ca29630350"),
        (Rule.AtMost("points", MaxNumber), """{"rule":"at_most","attribute":"points","maximum":9007199254740991}""",
            "88445e5a9544ea45f644e5e4c894b668881aeb657d227d165c5d3ad029231753"),
        (Rule.OnOrAfter("joined", DateOnly.MinValue), """{"rule":"on_or_after","attribute":"joined","date":"0001-01-01"}""",
            "8d137b94d17c96090a7fa371e369656738f3ebda1612d58a53b96df3018e4117"),
        (Rule.OnOrBefore("joined", new(2020, 2, 29)), """{"rule":"on_or_before","attribute":"joined","date":"2020-02-29"}""",
            "a96bda055f8e62886b30ec030fc0e26b62790fe1cecf92fbd7730b26dd663c4e"),
        (Rule.StillValid("licence_ends"), """{"rule":"still_valid","attribute":"licence_ends"}""",
            "dc0f8979d3d166b23b6f074d9d5e7e465a2601deb429598d4e6651e6609f4d47"),
        (Rule.All(Rule.AgeAtLeast("birth_date", 18), Rule.OneOf("city", "Wellington", "Auckland")),
            """{"rule":"all","rules":[{"rule":"age_at_least","attribute":"birth_date","years":18},{"rule":"one_of","attribute":"city","values":["Auckland","Wellington"]}]}""",
            "759608843e36335d3b8432e5e230848086c21d71f8a995329fbac9f7076515c2"),
        (Rule.Any(Rule.IsTrue("b"), Rule.IsTrue("a")), """{"rule":"any","rules":[{"rule":"is_true","attribute":"b"},{"rule":"is_true","attribute":"a"}]}""",
            "66a89e6aeee5e908f5a7bf1f61a9b03bb310444b7a5810b72458bd9a0ba7d31f"),
        (Rule.Not(Rule.IsTrue("banned")), """{"rule":"not","of":{"rule":"is_true","attribute":"banned"}}""",
            "e770290b6f9e39a96d1ecec450d2a76744041e5c2f769043fc4361289b6171fb"),
        (Rule.Equal("t", "\"\\/\b\t\n\f\r\0\u0001\u001f\u007f<\u00e9\u2028\U0001f600"),
            """{"rule":"equal","attribute":"t","value":"\"\\/\b\t\n\f\r\u0000\u0001\u001f""" + "\u007f<\u00e9\u2028\U0001f600\"}",
            "d1c4b3b786e352d08cd1ffad3a9a91e1d5b0d834c7f19557aa55c1f42b1c6da9"),
    ];

    [Fact]
    public void The_published_form_never_changes()
    {
        foreach (var (rule, json, fingerprint) in Published)
        {
            Assert.Equal(json, rule.Canonical());
            Assert.Equal(fingerprint, Convert.ToHexStringLower(rule.Fingerprint()));
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(json), rule.ToJson()));
            Assert.Equal(json, Read(json).Canonical());
        }
    }

    /// <summary>The way it is really published: inside other JSON, written and read by System.Text.Json, which escapes more.</summary>
    [Fact]
    public void Survives_a_round_trip_through_ordinary_json()
    {
        foreach (var (rule, _, _) in Published)
        {
            var metadata = new JsonObject { ["bareproof_rule"] = rule.ToJson() }.ToJsonString(new() { WriteIndented = true });
            var read = Rule.FromJson(StrictJson.ParseObject(Encoding.UTF8.GetBytes(metadata), 10_000).GetProperty("bareproof_rule"));
            Assert.Equal(rule.Fingerprint(), read.Fingerprint());
        }
    }

    [Fact]
    public void The_deepest_rule_is_16_levels_of_json()
    {
        var rule = Rule.OneOf("a", "x");
        for (var i = 1; i < 8; i++) rule = Rule.All(rule);
        var json = Encoding.UTF8.GetBytes(rule.Canonical());
        Assert.Equal(rule.Fingerprint(), Rule.FromJson(StrictJson.ParseObject(json, 10_000)).Fingerprint());
        using var _ = JsonDocument.Parse(json, new() { MaxDepth = 16 });
        Assert.ThrowsAny<JsonException>(() => JsonDocument.Parse(json, new() { MaxDepth = 15 }));
    }

    [Fact]
    public void Only_the_order_of_values_is_ignored()
    {
        Assert.Equal(Rule.OneOf("a", "x", "y").Fingerprint(), Rule.OneOf("a", "y", "x").Fingerprint());
        Assert.Equal(Rule.OneOf("a", "x", "y").Fingerprint(), Read("""{ "values" : ["y", "\u0078"], "attribute":"a", "rule":"one_of" }""").Fingerprint());
        Assert.NotEqual(Rule.All(True, False).Fingerprint(), Rule.All(False, True).Fingerprint());
        Assert.NotEqual(Rule.Any(True, False).Fingerprint(), Rule.Any(False, True).Fingerprint());
        // By UTF-16 code unit: capitals first, and an emoji (d83d) before U+FF01. UTF-8 order would differ.
        Assert.Equal("""{"rule":"one_of","attribute":"a","values":["B","a","é","😀","！"]}""", Rule.OneOf("a", "！", "é", "a", "😀", "B").Canonical());
    }

    [Fact]
    public void Similar_rules_have_different_fingerprints()
    {
        Rule[] rules =
        [
            Rule.AgeAtLeast("a", 18), Rule.AgeAtLeast("a", 19), Rule.AgeAtLeast("b", 18), Rule.AgeUnder("a", 18), Rule.IsTrue("a"), Rule.StillValid("a"),
            Rule.Equal("a", "x"), Rule.OneOf("a", "x"), Rule.OneOf("a", "x,y"), Rule.OneOf("a", "x", "y"), Rule.OneOf("a", "x\",\"y"),
            Rule.AtLeast("a", 1), Rule.AtMost("a", 1), Rule.AtLeast("a", -1), Rule.OnOrAfter("a", new(2020, 1, 1)), Rule.OnOrBefore("a", new(2020, 1, 1)),
            Rule.All(True), Rule.Any(True), Rule.Not(True), True, Rule.All(True, True), Rule.Not(Rule.Not(True)), Rule.All(Rule.All(True), True), Rule.All(Rule.All(True, True)),
        ];
        Assert.Equal(rules.Length, rules.Select(r => Convert.ToHexString(r.Fingerprint())).Distinct().Count());
    }

    [Fact]
    public void Changing_the_returned_json_or_hash_does_not_change_the_rule()
    {
        var rule = Rule.AgeAtLeast("a", 18);
        var before = rule.Fingerprint();
        rule.ToJson()["years"] = 1;
        rule.Fingerprint()[0] ^= 1;
        Assert.Equal(18, (int)rule.ToJson()["years"]!);
        Assert.Equal(before, rule.Fingerprint());
    }

    [Fact]
    public void The_computers_language_does_not_matter()
    {
        var saved = CultureInfo.CurrentCulture;
        try
        {
            var strange = (CultureInfo)CultureInfo.InvariantCulture.Clone();
            strange.NumberFormat.NegativeSign = "minus";
            strange.DateTimeFormat.DateSeparator = "/";
            foreach (var culture in new[] { strange, new CultureInfo("ar-SA"), new CultureInfo("th-TH"), new CultureInfo("sv-SE"), new CultureInfo("tr-TR") })
            {
                CultureInfo.CurrentCulture = culture;
                The_published_form_never_changes();
                Assert.Equal("age_over_05", Fact.AgeAtLeast(5).Id);
            }
        }
        finally
        {
            CultureInfo.CurrentCulture = saved;
        }
    }

    [Theory]
    // Not an object.
    [InlineData("null")] [InlineData("true")] [InlineData("1")] [InlineData("\"is_true\"")] [InlineData("[]")] [InlineData("""[{"rule":"is_true","attribute":"a"}]""")]
    // Unknown rules.
    [InlineData("{}")] [InlineData("""{"rule":"IsTrue","attribute":"a"}""")] [InlineData("""{"rule":"IS_TRUE","attribute":"a"}""")]
    [InlineData("""{"rule":"","attribute":"a"}""")] [InlineData("""{"rule":"is_false","attribute":"a"}""")] [InlineData("""{"rule":null,"attribute":"a"}""")]
    [InlineData("""{"rule":1,"attribute":"a"}""")] [InlineData("""{"rule":["is_true"],"attribute":"a"}""")] [InlineData("""{"Rule":"is_true","attribute":"a"}""")]
    // Unknown and repeated fields.
    [InlineData("""{"rule":"is_true","attribute":"a","x":1}""")] [InlineData("""{"rule":"is_true","attribute":"a","years":18}""")]
    [InlineData("""{"rule":"is_true","attribute":"a","Attribute":"a"}""")] [InlineData("""{"rule":"is_true","attribute":"a","":null}""")]
    [InlineData("""{"rule":"is_true","attribute":"a","attribute":"b"}""")] [InlineData("""{"rule":"is_true","rule":"is_true","attribute":"a"}""")]
    [InlineData("""{"rule":"is_true","attribute":"a","\u0061ttribute":"b"}""")]
    [InlineData("""{"rule":"age_at_least","attribute":"a","years":18,"years":1}""")]
    [InlineData("""{"rule":"not","of":{"rule":"is_true","attribute":"a"},"rules":[]}""")]
    [InlineData("""{"rule":"not","of":{"rule":"is_true","attribute":"a","x":1}}""")]
    [InlineData("""{"rule":"all","rules":[{"rule":"is_true","attribute":"a"}],"attribute":"a"}""")]
    // Numbers in other forms.
    [InlineData("""{"rule":"age_at_least","attribute":"a","years":"18"}""")] [InlineData("""{"rule":"age_at_least","attribute":"a","years":18.0}""")]
    [InlineData("""{"rule":"age_at_least","attribute":"a","years":18.5}""")] [InlineData("""{"rule":"age_at_least","attribute":"a","years":1.8e1}""")]
    [InlineData("""{"rule":"at_least","attribute":"a","minimum":-0}""")] [InlineData("""{"rule":"at_least","attribute":"a","minimum":1E2}""")]
    [InlineData("""{"rule":"at_least","attribute":"a","minimum":9007199254740992}""")]
    [InlineData("""{"rule":"at_most","attribute":"a","maximum":-9007199254740992}""")]
    [InlineData("""{"rule":"at_most","attribute":"a","minimum":1}""")] [InlineData("""{"rule":"at_least","attribute":"a","maximum":1}""")]
    // Dates in other forms.
    [InlineData("""{"rule":"on_or_after","attribute":"a","date":"2020-1-31"}""")] [InlineData("""{"rule":"on_or_after","attribute":"a","date":"2020-02-30"}""")]
    [InlineData("""{"rule":"on_or_after","attribute":"a","date":"2021-02-29"}""")] [InlineData("""{"rule":"on_or_after","attribute":"a","date":"2020-01-31T00:00:00Z"}""")]
    [InlineData("""{"rule":"on_or_after","attribute":"a","date":" 2020-01-31"}""")] [InlineData("""{"rule":"on_or_after","attribute":"a","date":"2020-01-31 "}""")]
    [InlineData("""{"rule":"on_or_after","attribute":"a","date":"31-01-2020"}""")] [InlineData("""{"rule":"on_or_after","attribute":"a","date":"0000-01-01"}""")]
    [InlineData("""{"rule":"on_or_after","attribute":"a","date":"10000-01-01"}""")] [InlineData("""{"rule":"on_or_after","attribute":"a","date":"２０２０-01-31"}""")]
    [InlineData("""{"rule":"on_or_before","attribute":"a","date":""}""")] [InlineData("""{"rule":"on_or_before","attribute":"a","date":20200131}""")]
    // Lists.
    [InlineData("""{"rule":"one_of","attribute":"a","values":"x"}""")] [InlineData("""{"rule":"one_of","attribute":"a","values":{"0":"x"}}""")]
    [InlineData("""{"rule":"one_of","attribute":"a","values":["x",1]}""")] [InlineData("""{"rule":"one_of","attribute":"a","values":["x",null]}""")]
    [InlineData("""{"rule":"all","rules":{"rule":"is_true","attribute":"a"}}""")] [InlineData("""{"rule":"any","rules":["is_true"]}""")]
    [InlineData("""{"rule":"any","rules":[null]}""")] [InlineData("""{"rule":"any","rules":[{"rule":"is_true","attribute":"a"},{}]}""")]
    [InlineData("""{"rule":"not","of":[{"rule":"is_true","attribute":"a"}]}""")] [InlineData("""{"rule":"not","of":null}""")]
    public void Refuses_malformed_rules(string json) => Assert.Throws<FormatException>(() => Read(json));

    [Fact]
    public void Refuses_a_missing_element() => Assert.Throws<FormatException>(() => Rule.FromJson(default));

    [Fact]
    public void Every_field_is_needed_and_has_one_type()
    {
        string[] others = ["null", "true", "false", "1", "\"x\"", "[]", "{}", "[1]", "{\"a\":1}"];
        var refused = 0;
        foreach (var (_, json, _) in Published)
            foreach (var (name, value) in JsonNode.Parse(json)!.AsObject())
            {
                var without = JsonNode.Parse(json)!.AsObject();
                without.Remove(name);
                Assert.Throws<FormatException>(() => Read(without.ToJsonString()));
                foreach (var other in others.Select(o => JsonNode.Parse(o)).Where(o => o?.GetValueKind() != value!.GetValueKind()))
                {
                    var changed = JsonNode.Parse(json)!.AsObject();
                    changed[name] = other;
                    Assert.Throws<FormatException>(() => Read(changed.ToJsonString()));
                    refused++;
                }
            }
        Assert.True(refused > 200);
    }

    /// <summary>A damaged rule is refused or gets another fingerprint, unless the change was only to how a character is escaped.</summary>
    [Fact]
    public void Every_changed_bit_and_cut_is_noticed()
    {
        foreach (var (rule, json, _) in Published)
        {
            var bytes = Encoding.UTF8.GetBytes(json);
            for (var length = 0; length < bytes.Length; length++)
                Assert.Throws<MalformedJoseException>(() => StrictJson.ParseObject(bytes.AsSpan(0, length), 10_000));
            for (var bit = 0; bit < bytes.Length * 8; bit++)
            {
                var damaged = bytes.ToArray();
                damaged[bit / 8] ^= (byte)(1 << (bit % 8));
                try
                {
                    var read = Rule.FromJson(StrictJson.ParseObject(damaged, 10_000));
                    var sameText = json.Contains("\\u001f") && Encoding.UTF8.GetString(damaged) == json.Replace("\\u001f", "\\u001F");
                    Assert.Equal(sameText, rule.Fingerprint().SequenceEqual(read.Fingerprint()));
                }
                catch (Exception e) when (e is MalformedJoseException or FormatException)
                {
                }
            }
        }
    }
}
