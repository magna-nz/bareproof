using System.Text.Json;
using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

/// <summary>The rules shown in the docs. .github/scripts/check-docs.py fails if the docs say something else.</summary>
public class DocsRuleTests
{
    private static UserAttributes User => new();

    private static void Gives(Truth expected, Rule rule, UserAttributes user) => Assert.Equal(expected, rule.Now3Weeks(user));

    [Fact]
    public void Teenager()
    {
        var teenager = Rule.All(
            Rule.AgeAtLeast("birth_date", 13),
            Rule.AgeUnder("birth_date", 20));

        Gives(Truth.True, teenager, User.Set("birth_date", Date("2010-06-01")));
        Gives(Truth.False, teenager, User.Set("birth_date", Date("1990-06-01")));
        Gives(Truth.False, teenager, User.Set("birth_date", Date("2016-06-01")));
        Gives(Truth.Unknown, teenager, User.Set("birth_date", Date("2006-12-30"))); // Turns 20 next week.
        Gives(Truth.Unknown, teenager, User);
    }

    [Fact]
    public void Driver()
    {
        var canDrive = Rule.All(
            Rule.OneOf("licence_class", "car", "truck"),
            Rule.StillValid("licence_ends"),
            Rule.Not(Rule.IsTrue("is_suspended")));

        var user = User.Set("licence_class", "car").Set("licence_ends", Date("2028-03-31"));
        Gives(Truth.True, canDrive, user.Set("is_suspended", false));
        Gives(Truth.False, canDrive, user.Set("is_suspended", true));
        Gives(Truth.Unknown, canDrive, user); // Nobody recorded whether they are suspended.
        Gives(Truth.False, canDrive, User.Set("licence_class", "car").Set("is_suspended", false).Set("licence_ends", Date("2026-11-30")));
        Gives(Truth.False, canDrive, User.Set("licence_class", "Car").Set("is_suspended", false).Set("licence_ends", Date("2028-03-31")));
    }

    [Fact]
    public void Discount()
    {
        var getsDiscount = Rule.Any(
            Rule.AgeAtLeast("birth_date", 65),
            Rule.All(
                Rule.IsTrue("is_student"),
                Rule.StillValid("course_ends")));

        Gives(Truth.True, getsDiscount, User.Set("birth_date", Date("1950-01-01")));
        Gives(Truth.True, getsDiscount, User.Set("is_student", true).Set("course_ends", Date("2027-11-30")));
        Gives(Truth.False, getsDiscount, User.Set("birth_date", Date("2000-01-01")).Set("is_student", false));
        Gives(Truth.Unknown, getsDiscount, User.Set("is_student", true));
    }

    [Fact]
    public void Customer()
    {
        var goldMember = Rule.All(
            Rule.AtLeast("points", 5_000),
            Rule.OnOrBefore("joined", new DateOnly(2024, 12, 31)),
            Rule.Not(Rule.Equal("status", "closed")));

        var user = User.Set("joined", Date("2020-05-01")).Set("status", "open");
        Gives(Truth.True, goldMember, user.Set("points", 5_000));
        Gives(Truth.False, goldMember, user.Set("points", 4_999));
        Gives(Truth.False, goldMember, User.Set("joined", Date("2020-05-01")).Set("status", "closed").Set("points", 9_000));
        Gives(Truth.False, goldMember, User.Set("joined", Date("2025-01-01")).Set("status", "open").Set("points", 9_000));
    }

    [Fact]
    public void Calculated()
    {
        var (balance, lateDays, homes) = (0m, 3, new[] { "Auckland", "Paris" });
        var attributes = new UserAttributes()
            .Set("owes_nothing", balance <= 0)
            .Set("late_days", lateDays)
            .Set("has_home_in_auckland", homes.Contains("Auckland"));

        var goodTenant = Rule.All(
            Rule.IsTrue("owes_nothing"),
            Rule.AtMost("late_days", 5),
            Rule.IsTrue("has_home_in_auckland"));

        Gives(Truth.True, goodTenant, attributes);
        Gives(Truth.False, goodTenant, User.Set("owes_nothing", false).Set("late_days", lateDays).Set("has_home_in_auckland", true));
    }

    [Fact]
    public void From_json()
    {
        const string text = """
            { "rule": "all", "rules": [
              { "rule": "age_at_least", "attribute": "birth_date", "years": 18 },
              { "rule": "one_of", "attribute": "city", "values": ["Auckland", "Wellington"] } ] }
            """;

        using var json = JsonDocument.Parse(text);
        var rule = Rule.FromJson(json.RootElement);

        Gives(Truth.True, rule, User.Set("birth_date", Date("1990-04-12")).Set("city", "Auckland"));
        Gives(Truth.False, rule, User.Set("birth_date", Date("1990-04-12")).Set("city", "Paris"));
    }

    [Fact]
    public void Try_it()
    {
        var user = new UserAttributes()
            .Set("birth_date", new DateOnly(1990, 4, 12));
        var now = DateTimeOffset.UtcNow;

        // Over the three weeks that a credential may last.
        var answer = Rule.AgeAtLeast("birth_date", 18)
            .Evaluate(user, now, now.AddDays(21));

        Assert.Equal(Truth.True, answer);
    }
}
