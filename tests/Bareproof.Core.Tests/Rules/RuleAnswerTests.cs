using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

public class RuleAnswerTests
{
    private static UserAttributes Text(string value) => new UserAttributes().Set("a", value);
    private static UserAttributes Number(long value) => new UserAttributes().Set("a", value);
    private static UserAttributes Day(string value) => new UserAttributes().Set("a", Date(value));

    /// <summary>Each rule that reads an attribute, with the one type it accepts and values that make it true and false.</summary>
    private static readonly (Rule Rule, Type Type, UserAttributes Yes, UserAttributes No)[] Leaves =
    [
        (Rule.AgeAtLeast("a", 18), typeof(DateOnly), Day("1990-01-01"), Day("2020-01-01")),
        (Rule.AgeUnder("a", 18), typeof(DateOnly), Day("2020-01-01"), Day("1990-01-01")),
        (Rule.IsTrue("a"), typeof(bool), new UserAttributes().Set("a", true), new UserAttributes().Set("a", false)),
        (Rule.Equal("a", "x"), typeof(string), Text("x"), Text("y")),
        (Rule.OneOf("a", "x", "z"), typeof(string), Text("z"), Text("y")),
        (Rule.AtLeast("a", 5), typeof(long), Number(5), Number(4)),
        (Rule.AtMost("a", 5), typeof(long), Number(5), Number(6)),
        (Rule.OnOrAfter("a", Date("2020-01-01")), typeof(DateOnly), Day("2020-01-01"), Day("2019-12-31")),
        (Rule.OnOrBefore("a", Date("2020-01-01")), typeof(DateOnly), Day("2020-01-01"), Day("2020-01-02")),
        (Rule.StillValid("a"), typeof(DateOnly), Day("2030-01-01"), Day("2020-01-01")),
    ];

    [Fact]
    public void Every_rule_can_be_true_and_false()
    {
        foreach (var (rule, _, yes, no) in Leaves)
        {
            Assert.Equal(Truth.True, rule.Now3Weeks(yes));
            Assert.Equal(Truth.False, Rule.Not(rule).Now3Weeks(yes));
            Assert.Equal(Truth.False, rule.Now3Weeks(no));
            Assert.Equal(Truth.True, Rule.Not(rule).Now3Weeks(no));
        }
    }

    [Fact]
    public void A_missing_attribute_is_unknown_even_inside_not()
    {
        var others = new UserAttributes().Set("aa", true).Set("b", "x");
        foreach (var (rule, _, _, _) in Leaves)
        {
            Assert.Equal(Truth.Unknown, rule.Now3Weeks(new()));
            Assert.Equal(Truth.Unknown, rule.Now3Weeks(others));
            Assert.Equal(Truth.Unknown, Rule.Not(rule).Now3Weeks(others));
        }
    }

    [Fact]
    public void Each_wrong_type_is_unknown_even_inside_not()
    {
        (Type Type, UserAttributes[] Values)[] types =
        [
            (typeof(string), [Text("x"), Text("true"), Text("5"), Text("1990-01-01"), Text("2030-01-01")]),
            (typeof(long), [Number(0), Number(1), Number(5), Number(19900101)]),
            (typeof(bool), [new UserAttributes().Set("a", true), new UserAttributes().Set("a", false)]),
            (typeof(DateOnly), [Day("1990-01-01"), Day("2030-01-01")]),
        ];
        var checks = 0;
        foreach (var (rule, accepted, _, _) in Leaves)
            foreach (var value in types.Where(t => t.Type != accepted).SelectMany(t => t.Values))
            {
                Assert.Equal(Truth.Unknown, rule.Now3Weeks(value));
                Assert.Equal(Truth.Unknown, Rule.Not(rule).Now3Weeks(value));
                checks++;
            }
        Assert.Equal(5 * 11 + 2 * 8 + 2 * 9 + 11, checks); // 5 date, 2 text, 2 number and 1 yes/no rule.
    }

    [Theory]
    [InlineData("Wellington", Truth.True)]
    [InlineData("wellington", Truth.False)]
    [InlineData("Wellington ", Truth.False)]
    [InlineData(" Wellington", Truth.False)]
    [InlineData("Wellingto", Truth.False)]
    [InlineData("Wellington\0", Truth.False)] // Culture comparison ignores this and the next.
    [InlineData("Welling\u00adton", Truth.False)]
    [InlineData("", Truth.Unknown)]
    [InlineData(" ", Truth.Unknown)]
    [InlineData("\t\r\n\u00a0\u3000", Truth.Unknown)]
    [InlineData("\u200b", Truth.Unknown)] // Zero width space.
    [InlineData("\ufeff", Truth.Unknown)] // Byte order mark.
    [InlineData("\u00ad \u200d", Truth.Unknown)] // Soft hyphen and joiner.
    [InlineData("\0\u0001", Truth.Unknown)]
    [InlineData("\u2800", Truth.Unknown)] // Blank braille.
    [InlineData("\u3164\u115f\u1160\uffa0", Truth.Unknown)] // Hangul fillers.
    [InlineData("\ufe0f\u034f\u20dd", Truth.Unknown)] // Marks with nothing to mark.
    [InlineData("\U000e0041\U000e0fff", Truth.Unknown)] // A tag and an unassigned character, beyond 16 bits.
    [InlineData("\u200b-", Truth.False)]
    [InlineData("\u6771\u4eac", Truth.False)]
    [InlineData("\u2764\ufe0f", Truth.False)] // An emoji with a mark.
    [InlineData("\U0001f600", Truth.False)]
    public void Text_must_match_exactly(string value, Truth expected)
    {
        Assert.Equal(expected, Rule.Equal("a", "Wellington").Now3Weeks(Text(value)));
        Assert.Equal(expected, Rule.OneOf("a", "Auckland", "Wellington").Now3Weeks(Text(value)));
        var opposite = expected switch { Truth.True => Truth.False, Truth.False => Truth.True, _ => Truth.Unknown };
        Assert.Equal(opposite, Rule.Not(Rule.Equal("a", "Wellington")).Now3Weeks(Text(value)));
        Assert.Equal(opposite, Rule.Not(Rule.OneOf("a", "Auckland", "Wellington")).Now3Weeks(Text(value)));
    }

    [Fact]
    public void Text_with_half_a_surrogate_pair_is_unknown()
    {
        Assert.Equal(Truth.Unknown, Rule.Equal("a", "x").Now3Weeks(Text("\ud800")));
        Assert.Equal(Truth.Unknown, Rule.OneOf("a", "x").Now3Weeks(Text("x\udc00")));
        Assert.Equal(Truth.False, Rule.Equal("a", "x").Now3Weeks(Text("\ud83d\ude00")));
    }

    [Fact]
    public void Text_too_long_for_a_rule_is_unknown()
    {
        var longest = new string('x', 256);
        foreach (var rule in new[] { Rule.Equal("a", longest), Rule.OneOf("a", longest) })
        {
            Assert.Equal(Truth.True, rule.Now3Weeks(Text(longest)));
            Assert.Equal(Truth.False, rule.Now3Weeks(Text(longest[1..])));
            Assert.Equal(Truth.Unknown, rule.Now3Weeks(Text(longest + "x")));
        }
    }

    [Fact]
    public void Accents_written_two_ways_are_different()
    {
        Assert.Equal(Truth.True, Rule.Equal("a", "caf\u00e9").Now3Weeks(Text("caf\u00e9")));
        Assert.Equal(Truth.False, Rule.Equal("a", "caf\u00e9").Now3Weeks(Text("cafe\u0301")));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    [InlineData(-100)]
    [InlineData(-9_007_199_254_740_991)]
    [InlineData(9_007_199_254_740_991)]
    public void Numbers_include_the_limit(long limit)
    {
        Assert.Equal(Truth.True, Rule.AtLeast("a", limit).Now3Weeks(Number(limit)));
        Assert.Equal(Truth.True, Rule.AtMost("a", limit).Now3Weeks(Number(limit)));
        {
            Assert.Equal(Truth.False, Rule.AtLeast("a", limit).Now3Weeks(Number(limit - 1)));
            Assert.Equal(Truth.True, Rule.AtMost("a", limit).Now3Weeks(Number(limit - 1)));
        }
        {
            Assert.Equal(Truth.True, Rule.AtLeast("a", limit).Now3Weeks(Number(limit + 1)));
            Assert.Equal(Truth.False, Rule.AtMost("a", limit).Now3Weeks(Number(limit + 1)));
        }
    }

    // Written out from section 8, not calculated.
    [Theory]
    [InlineData(Truth.False, Truth.False, Truth.False, Truth.False)]
    [InlineData(Truth.False, Truth.Unknown, Truth.False, Truth.Unknown)]
    [InlineData(Truth.False, Truth.True, Truth.False, Truth.True)]
    [InlineData(Truth.Unknown, Truth.False, Truth.False, Truth.Unknown)]
    [InlineData(Truth.Unknown, Truth.Unknown, Truth.Unknown, Truth.Unknown)]
    [InlineData(Truth.Unknown, Truth.True, Truth.Unknown, Truth.True)]
    [InlineData(Truth.True, Truth.False, Truth.False, Truth.True)]
    [InlineData(Truth.True, Truth.Unknown, Truth.Unknown, Truth.True)]
    [InlineData(Truth.True, Truth.True, Truth.True, Truth.True)]
    public void All_and_any_follow_the_truth_table(Truth a, Truth b, Truth all, Truth any)
    {
        Assert.Equal(all, Rule.All(Always(a), Always(b)).Now3Weeks(YesAndNo));
        Assert.Equal(any, Rule.Any(Always(a), Always(b)).Now3Weeks(YesAndNo));
    }

    [Theory]
    [InlineData(Truth.False, Truth.True)]
    [InlineData(Truth.Unknown, Truth.Unknown)]
    [InlineData(Truth.True, Truth.False)]
    public void Not_follows_the_truth_table(Truth part, Truth expected)
    {
        Assert.Equal(expected, Rule.Not(Always(part)).Now3Weeks(YesAndNo));
        Assert.Equal(part, Rule.Not(Rule.Not(Always(part))).Now3Weeks(YesAndNo));
        Assert.Equal(part, Rule.All(Always(part)).Now3Weeks(YesAndNo));
        Assert.Equal(part, Rule.Any(Always(part)).Now3Weeks(YesAndNo));
    }

    [Fact]
    public void Three_parts_give_the_same_answer_in_any_order()
    {
        Truth[] all = [Truth.False, Truth.Unknown, Truth.True];
        foreach (var a in all) foreach (var b in all) foreach (var c in all)
        {
            Truth[] parts = [a, b, c]; // False < Unknown < True, so All is the lowest and Any the highest.
            Assert.Equal(parts.Min(), Rule.All(Always(a), Always(b), Always(c)).Now3Weeks(YesAndNo));
            Assert.Equal(parts.Max(), Rule.Any(Always(a), Always(b), Always(c)).Now3Weeks(YesAndNo));
        }
    }

    [Fact]
    public void Changing_an_array_afterwards_does_not_change_the_rule()
    {
        Rule[] parts = [False, True];
        string[] cities = ["Auckland", "Wellington"];
        var (all, any, oneOf) = (Rule.All(parts), Rule.Any([Unknown, .. parts]), Rule.OneOf("a", cities));
        parts[0] = True;
        cities[0] = "Paris";
        Assert.Equal(Truth.False, all.Now3Weeks(YesAndNo));
        Assert.Equal(Truth.True, any.Now3Weeks(YesAndNo));
        Assert.Equal(Truth.False, oneOf.Now3Weeks(Text("Paris")));
        Assert.Equal(Truth.True, oneOf.Now3Weeks(Text("Auckland")));

        string[] unsorted = ["b", "a"];
        _ = Rule.OneOf("a", unsorted);
        Assert.Equal(["b", "a"], unsorted); // The caller's array is not sorted for them.
    }

    [Fact]
    public void Refuses_a_period_that_is_empty_or_backwards()
    {
        Assert.Throws<ArgumentException>(() => True.Evaluate(YesAndNo, Now, Now));
        Assert.Throws<ArgumentException>(() => True.Evaluate(YesAndNo, Now, Now.AddTicks(-1)));
        Assert.Throws<ArgumentException>(() => True.Evaluate(YesAndNo, Now, Now.ToOffset(TimeSpan.FromHours(14)))); // The same moment.
        Assert.Throws<ArgumentNullException>(() => True.Evaluate(null!, Now, Now.AddDays(1)));
        Assert.Equal(Truth.True, True.Evaluate(YesAndNo, Now, Now.AddTicks(1)));
        Assert.Equal(Truth.True, True.Evaluate(YesAndNo, DateTimeOffset.MinValue, DateTimeOffset.MaxValue));
    }

    [Fact]
    public void The_specs_example_works()
    {
        var rule = Rule.All(Rule.AgeAtLeast("birth_date", 18), Rule.OneOf("city", "Wellington", "Auckland"));
        var user = new UserAttributes().Set("birth_date", Date("2000-05-05"));
        Assert.Equal(Truth.True, rule.Now3Weeks(user.Set("city", "Auckland")));
        Assert.Equal(Truth.False, rule.Now3Weeks(user.Set("city", "Paris")));
        Assert.Equal(Truth.Unknown, rule.Now3Weeks(user));
    }
}
