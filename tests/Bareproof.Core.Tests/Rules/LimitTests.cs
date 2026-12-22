using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

/// <summary>Every limit at, below and above its boundary, built in code and read from JSON.</summary>
public class LimitTests
{
    public static readonly string[] BadNames =
        ["", new('a', 65), "Birth_date", "birth-date", "birth date", "a.b", "a\n", "a\0", "é", "\u0131", "\u0661", "\ud800", "a\""];

    private static void Allowed(Func<Rule> build, string json) => Assert.Equal(build().Canonical(), Read(json).Canonical());

    private static void Refused(Func<Rule> build, string json)
    {
        Assert.ThrowsAny<ArgumentException>(build);
        Assert.Throws<FormatException>(() => Read(json));
    }

    [Fact]
    public void Attribute_names_in_every_rule()
    {
        (Func<string, Rule> Build, string Others)[] rules =
        [
            (a => Rule.AgeAtLeast(a, 18), "\"rule\":\"age_at_least\",\"years\":18"),
            (a => Rule.AgeUnder(a, 18), "\"rule\":\"age_under\",\"years\":18"),
            (Rule.IsTrue, "\"rule\":\"is_true\""),
            (a => Rule.Equal(a, "x"), "\"rule\":\"equal\",\"value\":\"x\""),
            (a => Rule.OneOf(a, "x"), "\"rule\":\"one_of\",\"values\":[\"x\"]"),
            (a => Rule.AtLeast(a, 1), "\"rule\":\"at_least\",\"minimum\":1"),
            (a => Rule.AtMost(a, 1), "\"rule\":\"at_most\",\"maximum\":1"),
            (a => Rule.OnOrAfter(a, Date("2020-01-01")), "\"rule\":\"on_or_after\",\"date\":\"2020-01-01\""),
            (a => Rule.OnOrBefore(a, Date("2020-01-01")), "\"rule\":\"on_or_before\",\"date\":\"2020-01-01\""),
            (Rule.StillValid, "\"rule\":\"still_valid\""),
        ];
        foreach (var (build, others) in rules)
        {
            // Escapes, so that the JSON itself is valid even for half a surrogate pair.
            string Json(string name) => $"{{\"attribute\":\"{string.Concat(name.Select(c => $"\\u{(int)c:x4}"))}\",{others}}}";
            foreach (var name in new[] { "a", new string('a', 63), new string('a', 64), "abcdefghijklmnopqrstuvwxyz0123456789_", "9", "_" })
                Allowed(() => build(name), Json(name));
            foreach (var name in BadNames) Refused(() => build(name), Json(name));
            Assert.Throws<ArgumentNullException>(() => build(null!));
        }
    }

    [Theory]
    [InlineData(1, true)] [InlineData(2, true)] [InlineData(129, true)] [InlineData(130, true)]
    [InlineData(0, false)] [InlineData(-1, false)] [InlineData(131, false)] [InlineData(int.MinValue, false)] [InlineData(int.MaxValue, false)]
    public void Years(int years, bool allowed)
    {
        Action<Func<Rule>, string> check = allowed ? Allowed : Refused;
        check(() => Rule.AgeAtLeast("a", years), $"{{\"rule\":\"age_at_least\",\"attribute\":\"a\",\"years\":{years}}}");
        check(() => Rule.AgeUnder("a", years), $"{{\"rule\":\"age_under\",\"attribute\":\"a\",\"years\":{years}}}");
    }

    [Fact]
    public void Years_that_would_wrap_around_to_18() =>
        Assert.Throws<FormatException>(() => Read($"{{\"rule\":\"age_at_least\",\"attribute\":\"a\",\"years\":{(1L << 32) + 18}}}"));

    [Theory]
    [InlineData(0, false)] [InlineData(1, true)] [InlineData(2, true)] [InlineData(255, true)] [InlineData(256, true)] [InlineData(257, false)]
    public void Text_length(int length, bool allowed)
    {
        Action<Func<Rule>, string> check = allowed ? Allowed : Refused;
        var text = new string('x', length);
        check(() => Rule.Equal("a", text), $"{{\"rule\":\"equal\",\"attribute\":\"a\",\"value\":\"{text}\"}}");
        check(() => Rule.OneOf("a", "ok", text), $"{{\"rule\":\"one_of\",\"attribute\":\"a\",\"values\":[\"ok\",\"{text}\"]}}");
    }

    [Fact]
    public void Text_with_half_a_surrogate_pair()
    {
        // Not InlineData, which would replace them.
        foreach (var text in new[] { "\ud800", "\udc00", "a\ud83d", "\ude00\ud83d", "\ud83dx" }) CheckHalfPair(text);
        Allowed(() => Rule.Equal("a", "x\ud83d\ude00"), "{\"rule\":\"equal\",\"attribute\":\"a\",\"value\":\"x\\ud83d\\ude00\"}");
    }

    private static void CheckHalfPair(string text)
    {
        var escaped = string.Concat(text.Select(c => $"\\u{(int)c:x4}"));
        Refused(() => Rule.Equal("a", text), $"{{\"rule\":\"equal\",\"attribute\":\"a\",\"value\":\"{escaped}\"}}");
        Refused(() => Rule.OneOf("a", text), $"{{\"rule\":\"one_of\",\"attribute\":\"a\",\"values\":[\"{escaped}\"]}}");
        Assert.Throws<FormatException>(() => Read($"{{\"rule\":\"is_true\",\"attribute\":\"a\",\"{escaped}\":1}}"));
        Assert.Throws<FormatException>(() => Read($"{{\"rule\":\"{escaped}\",\"attribute\":\"a\"}}"));
    }

    [Theory]
    [InlineData(0, false)] [InlineData(1, true)] [InlineData(2, true)] [InlineData(99, true)] [InlineData(100, true)] [InlineData(101, false)]
    public void Number_of_values(int count, bool allowed)
    {
        Action<Func<Rule>, string> check = allowed ? Allowed : Refused;
        string[] values = [.. Enumerable.Range(0, count).Select(i => $"v{i}")];
        check(() => Rule.OneOf("a", values), $"{{\"rule\":\"one_of\",\"attribute\":\"a\",\"values\":[{string.Join(',', values.Select(Quote))}]}}");
    }

    [Fact]
    public void Values_must_differ()
    {
        Refused(() => Rule.OneOf("a", "x", "y", "x"), "{\"rule\":\"one_of\",\"attribute\":\"a\",\"values\":[\"x\",\"y\",\"x\"]}");
        Allowed(() => Rule.OneOf("a", "x", "X"), "{\"rule\":\"one_of\",\"attribute\":\"a\",\"values\":[\"x\",\"X\"]}");
        Assert.Throws<ArgumentNullException>(() => Rule.OneOf("a", null!));
        Assert.Throws<ArgumentNullException>(() => Rule.OneOf("a", "x", null!));
        Assert.Throws<ArgumentNullException>(() => Rule.Equal("a", null!));
    }

    [Theory]
    [InlineData(1, true)] [InlineData(2, true)] [InlineData(7, true)] [InlineData(8, true)] [InlineData(9, false)] [InlineData(500, false)]
    public void Levels(int levels, bool allowed) => (allowed ? (Action<Func<Rule>, string>)Allowed : Refused)(() => Nested(levels), NestedJson(levels));

    /// <summary>Hostile JSON must be refused at level 9, not after following it to the end, which could exhaust the stack.</summary>
    [Fact]
    public void Reading_stops_at_the_level_limit()
    {
        const string open = "{\"rule\":\"not\",\"of\":";
        string BadAtLevel(int level) => string.Concat(Enumerable.Repeat(open, level - 1)) + "1" + new string('}', level - 1);
        Assert.Contains("JSON object", Assert.Throws<FormatException>(() => Read(BadAtLevel(8))).Message);
        Assert.Contains("8 levels", Assert.Throws<FormatException>(() => Read(BadAtLevel(9))).Message);
        Assert.Contains("8 levels", Assert.Throws<FormatException>(() => Read(BadAtLevel(900))).Message);
    }

    [Fact]
    public void Levels_count_the_deepest_part_of_every_kind_of_group()
    {
        var seven = Nested(7);
        var eight = Nested(8);
        foreach (var (group, name) in new[] { ((Func<Rule[], Rule>)Rule.All, "all"), (Rule.Any, "any") })
        {
            Allowed(() => group([True, seven, True]), $"{{\"rule\":\"{name}\",\"rules\":[{True.Canonical()},{NestedJson(7)},{True.Canonical()}]}}");
            Refused(() => group([True, eight, True]), $"{{\"rule\":\"{name}\",\"rules\":[{True.Canonical()},{NestedJson(8)},{True.Canonical()}]}}");
        }
    }

    [Theory]
    [InlineData(0, false)] [InlineData(1, true)] [InlineData(2, true)] [InlineData(62, true)] [InlineData(63, true)] [InlineData(64, false)] [InlineData(65, false)]
    public void Rules_in_one_group(int parts, bool allowed)
    {
        Action<Func<Rule>, string> check = allowed ? Allowed : Refused;
        Rule[] rules = [.. Enumerable.Repeat(True, parts)];
        var json = string.Join(',', rules.Select(r => r.Canonical()));
        check(() => Rule.All(rules), $"{{\"rule\":\"all\",\"rules\":[{json}]}}");
        check(() => Rule.Any(rules), $"{{\"rule\":\"any\",\"rules\":[{json}]}}");
    }

    [Theory]
    [InlineData(62, true)] [InlineData(63, true)] [InlineData(64, true)] [InlineData(65, false)]
    public void Rules_in_total(int total, bool allowed)
    {
        // Three groups, and the rest spread over them. The same rule used twice counts twice.
        var leaves = total - 3;
        Rule Build() => Rule.All(Rule.Any([.. Enumerable.Repeat(True, leaves / 2)]), Rule.Any([.. Enumerable.Repeat(True, leaves - leaves / 2)]));
        string Any(int n) => $"{{\"rule\":\"any\",\"rules\":[{string.Join(',', Enumerable.Repeat(True.Canonical(), n))}]}}";
        (allowed ? (Action<Func<Rule>, string>)Allowed : Refused)(Build, $"{{\"rule\":\"all\",\"rules\":[{Any(leaves / 2)},{Any(leaves - leaves / 2)}]}}");
    }

    [Fact]
    public void Not_counts_as_a_rule_too()
    {
        var full = Rule.All([.. Enumerable.Repeat(True, 63)]);
        Assert.Throws<ArgumentException>(() => Rule.Not(full));
        Assert.Throws<FormatException>(() => Read($"{{\"rule\":\"not\",\"of\":{full.Canonical()}}}"));
        _ = Rule.Not(Rule.All([.. Enumerable.Repeat(True, 62)]));
    }

    [Fact]
    public void Null_rules()
    {
        Assert.Throws<ArgumentNullException>(() => Rule.All(null!));
        Assert.Throws<ArgumentNullException>(() => Rule.Any(null!));
        Assert.Throws<ArgumentNullException>(() => Rule.Not(null!));
        Assert.Throws<ArgumentException>(() => Rule.All(True, null!));
        Assert.Throws<ArgumentException>(() => Rule.Any(True, null!));
    }
}
