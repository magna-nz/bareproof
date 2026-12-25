using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

public class DateRuleTests
{
    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);
    private static readonly TimeSpan Week3 = TimeSpan.FromDays(21);

    private static UserAttributes Day(string date) => new UserAttributes().Set("d", Date(date));

    // begins: the date starts in UTC+14. everywhere: it has started in UTC-12. Both worked out by hand.
    [Theory]
    [InlineData("2008-06-15", 18, "2026-06-14T10:00:00Z", "2026-06-15T12:00:00Z")]
    [InlineData("2008-01-01", 18, "2025-12-31T10:00:00Z", "2026-01-01T12:00:00Z")] // Across a new year.
    [InlineData("2008-12-31", 18, "2026-12-30T10:00:00Z", "2026-12-31T12:00:00Z")]
    [InlineData("2008-02-29", 18, "2026-02-27T10:00:00Z", "2026-03-01T12:00:00Z")] // Leap day, common year.
    [InlineData("2008-02-29", 20, "2028-02-28T10:00:00Z", "2028-02-29T12:00:00Z")] // Leap day, leap year.
    [InlineData("2008-02-28", 20, "2028-02-27T10:00:00Z", "2028-02-28T12:00:00Z")]
    [InlineData("2008-03-01", 20, "2028-02-29T10:00:00Z", "2028-03-01T12:00:00Z")]
    [InlineData("2007-03-01", 18, "2025-02-28T10:00:00Z", "2025-03-01T12:00:00Z")]
    [InlineData("1980-02-29", 20, "2000-02-28T10:00:00Z", "2000-02-29T12:00:00Z")] // 2000 has a leap day.
    [InlineData("2080-02-29", 20, "2100-02-27T10:00:00Z", "2100-03-01T12:00:00Z")] // 2100 does not.
    [InlineData("2026-06-15", 1, "2027-06-14T10:00:00Z", "2027-06-15T12:00:00Z")]
    [InlineData("1901-06-15", 125, "2026-06-14T10:00:00Z", "2026-06-15T12:00:00Z")]
    [InlineData("1904-02-29", 125, "2029-02-27T10:00:00Z", "2029-03-01T12:00:00Z")]
    public void Ages_change_only_when_everyone_on_earth_agrees(string born, int years, string begins, string everywhere)
    {
        var user = Day(born);
        var (first, last) = (Utc(begins), Utc(everywhere));
        CheckChange(Rule.AgeAtLeast("d", years), user, Truth.False, first, last, Truth.True);
        CheckChange(Rule.AgeUnder("d", years), user, Truth.True, first, last, Truth.False);
        // Not must be as careful as the opposite rule.
        CheckChange(Rule.Not(Rule.AgeAtLeast("d", years)), user, Truth.True, first, last, Truth.False);
        CheckChange(Rule.Not(Rule.AgeUnder("d", years)), user, Truth.False, first, last, Truth.True);
    }

    [Theory]
    [InlineData("2026-12-31", "2026-12-31T10:00:00Z", "2027-01-01T12:00:00Z")]
    [InlineData("2028-02-28", "2028-02-28T10:00:00Z", "2028-02-29T12:00:00Z")]
    [InlineData("2028-02-29", "2028-02-29T10:00:00Z", "2028-03-01T12:00:00Z")]
    [InlineData("2027-02-28", "2027-02-28T10:00:00Z", "2027-03-01T12:00:00Z")]
    public void The_end_date_is_the_last_valid_day_everywhere(string lastDay, string endsSomewhere, string endedEverywhere)
    {
        var (first, last) = (Utc(endsSomewhere), Utc(endedEverywhere));
        CheckChange(Rule.StillValid("d"), Day(lastDay), Truth.True, first, last, Truth.False);
        CheckChange(Rule.Not(Rule.StillValid("d")), Day(lastDay), Truth.False, first, last, Truth.True);
    }

    /// <summary>Checks the moments and the ends of periods, a tick and a second either side of both changes.</summary>
    private static void CheckChange(Rule rule, UserAttributes user, Truth before, DateTimeOffset first, DateTimeOffset last, Truth after)
    {
        foreach (var step in new[] { Tick, Second })
        {
            Assert.Equal(before, rule.At(user, first - step));
            Assert.Equal(Truth.Unknown, rule.At(user, first + step));
            Assert.Equal(Truth.Unknown, rule.At(user, last - step));
            Assert.Equal(after, rule.At(user, last + step));

            // The end is not included, so a period may end exactly at the first change.
            Assert.Equal(before, rule.Evaluate(user, first - Second - step, first - step));
            Assert.Equal(Truth.Unknown, rule.Evaluate(user, first - Second, first + step));
            Assert.Equal(Truth.Unknown, rule.Evaluate(user, last - step, last + Second));
        }
        Assert.Equal(Truth.Unknown, rule.At(user, first));
        Assert.Equal(after, rule.At(user, last));
        Assert.Equal(before, rule.Evaluate(user, first - Second, first));
        Assert.Equal(after, rule.Evaluate(user, last, last + Second));
        Assert.Equal(Truth.Unknown, rule.Evaluate(user, first - Second, last + Second)); // Changes during the period.
    }

    [Fact]
    public void A_birthday_during_the_credentials_life_is_unknown()
    {
        var user = Day("2009-01-01"); // 18 ten days after Now.
        Assert.Equal(Truth.Unknown, Rule.AgeAtLeast("d", 18).Now3Weeks(user));
        Assert.Equal(Truth.Unknown, Rule.AgeUnder("d", 18).Now3Weeks(user));
        Assert.Equal(Truth.Unknown, Rule.StillValid("d").Now3Weeks(Day("2027-01-01")));
    }

    /// <summary>Always true in fact, but no single part is, so the answer is a safe unknown.</summary>
    [Fact]
    public void Any_does_not_notice_that_its_parts_take_turns()
    {
        var either = Rule.Any(Rule.AgeUnder("d", 18), Rule.AgeAtLeast("d", 18));
        Assert.Equal(Truth.Unknown, either.Now3Weeks(Day("2009-01-01")));
        Assert.Equal(Truth.True, either.Now3Weeks(Day("2000-01-01")));
        Assert.Equal(Truth.True, either.Now3Weeks(Day("2020-01-01")));
    }

    [Fact]
    public void The_offset_of_the_period_does_not_matter()
    {
        var user = Day("2008-06-15");
        var change = Utc("2026-06-15T12:00:00Z");
        foreach (var hours in new[] { -14, -12, 0, 5.5, 14 })
        {
            var offset = TimeSpan.FromHours(hours);
            Assert.Equal(Truth.True, Rule.AgeAtLeast("d", 18).Evaluate(user, change.ToOffset(offset), (change + Week3).ToOffset(-offset)));
            Assert.Equal(Truth.Unknown, Rule.AgeAtLeast("d", 18).Evaluate(user, (change - Tick).ToOffset(offset), (change + Week3).ToOffset(-offset)));
        }
    }

    [Fact]
    public void A_date_of_birth_that_has_begun_nowhere_is_bad_data()
    {
        var user = Day("2026-06-15");
        var begins = Utc("2026-06-14T10:00:00Z");
        foreach (var step in new[] { Tick, Second })
        {
            CheckBadBirthDate(user, begins - step, begins - step + Tick);
            CheckBadBirthDate(user, begins - step, begins + Week3); // Bad only at the start.
        }
        CheckBadBirthDate(Day("9999-12-31"), Now, Now + Week3);
        Assert.Equal(Truth.True, Rule.AgeUnder("d", 18).Evaluate(user, begins, begins + Week3));
        Assert.Equal(Truth.False, Rule.AgeAtLeast("d", 18).Evaluate(user, begins, begins + Week3));
    }

    [Theory]
    [InlineData("1901-06-15", "2026-06-16T12:00:00Z")] // Turned 125 on 15 June, and that day has ended everywhere.
    [InlineData("1904-02-29", "2029-03-02T12:00:00Z")]
    [InlineData("1905-02-28", "2030-03-01T12:00:00Z")]
    [InlineData("1903-02-28", "2028-02-29T12:00:00Z")]
    public void A_date_of_birth_over_125_years_ago_is_bad_data(string born, string tooOld)
    {
        var (user, end) = (Day(born), Utc(tooOld));
        foreach (var step in new[] { Tick, Second })
        {
            CheckBadBirthDate(user, end, end + step);
            CheckBadBirthDate(user, end - TimeSpan.FromDays(100), end + step); // Bad only at the end.
        }
        Assert.Equal(Truth.True, Rule.AgeAtLeast("d", 124).Evaluate(user, end - Second, end));
        Assert.Equal(Truth.False, Rule.AgeUnder("d", 124).Evaluate(user, end - Second, end));
    }

    /// <summary>What software stores when no date was given.</summary>
    public static TheoryData<string> Placeholders => ["0001-01-01", "1601-01-01", "1753-01-01", "1899-12-30", "1899-12-31", "1900-01-01", "1904-01-01"];

    [Theory, MemberData(nameof(Placeholders))]
    public void A_placeholder_date_is_unknown_in_every_rule(string date)
    {
        CheckBadBirthDate(Day(date), Now, Now + Week3);
        foreach (var rule in new[] { Rule.OnOrBefore("d", Date("2020-01-01")), Rule.OnOrAfter("d", Date("2020-01-01")), Rule.OnOrBefore("d", Date(date)), Rule.StillValid("d") })
        {
            Assert.Equal(Truth.Unknown, rule.Now3Weeks(Day(date)));
            Assert.Equal(Truth.Unknown, Rule.Not(rule).Now3Weeks(Day(date)));
        }
    }

    [Theory]
    [InlineData("0001-01-02")] [InlineData("1601-01-02")] [InlineData("1753-02-01")] [InlineData("1899-12-29")] [InlineData("1900-01-02")] [InlineData("1900-02-01")] [InlineData("1901-01-01")] [InlineData("1903-12-31")] [InlineData("1904-01-02")] [InlineData("1970-01-01")]
    public void Dates_near_a_placeholder_are_real(string date) => Assert.Equal(Truth.True, Rule.OnOrBefore("d", Date("2020-01-01")).Now3Weeks(Day(date)));

    [Theory]
    [InlineData("1903-12-31")]
    [InlineData("1904-01-02")]
    [InlineData("1970-01-01")]
    public void A_date_of_birth_next_to_a_placeholder_gives_an_age(string born)
    {
        Assert.Equal(Truth.True, Rule.AgeAtLeast("d", 18).Now3Weeks(Day(born)));
        Assert.Equal(Truth.False, Rule.AgeUnder("d", 18).Now3Weeks(Day(born)));
        Assert.Equal(Truth.True, Rule.OnOrAfter("d", Date(born)).Now3Weeks(Day(born)));
        Assert.Equal(Truth.False, Rule.StillValid("d").Now3Weeks(Day(born))); // A real date, long past.
    }

    private static void CheckBadBirthDate(UserAttributes user, DateTimeOffset from, DateTimeOffset until)
    {
        foreach (var years in new[] { 1, 18, 99, 130 })
            foreach (var rule in new[] { Rule.AgeAtLeast("d", years), Rule.AgeUnder("d", years) })
            {
                Assert.Equal(Truth.Unknown, rule.Evaluate(user, from, until));
                Assert.Equal(Truth.Unknown, Rule.Not(rule).Evaluate(user, from, until));
            }
    }

    [Fact]
    public void Stored_dates_are_compared_without_time()
    {
        DateTimeOffset[] moments = [DateTimeOffset.MinValue, Utc("2020-02-29T00:00:00Z"), Now, DateTimeOffset.MaxValue.AddDays(-22)];
        (string Stored, Truth After, Truth Before)[] cases =
        [
            ("0001-01-01", Truth.Unknown, Truth.Unknown), ("0001-01-02", Truth.False, Truth.True), ("2020-02-28", Truth.False, Truth.True), ("2020-02-29", Truth.True, Truth.True),
            ("2020-03-01", Truth.True, Truth.False), ("9999-12-31", Truth.True, Truth.False),
        ];
        foreach (var from in moments)
            foreach (var (stored, after, before) in cases)
            {
                Assert.Equal(after, Rule.OnOrAfter("d", Date("2020-02-29")).Evaluate(Day(stored), from, from + Week3));
                Assert.Equal(before, Rule.OnOrBefore("d", Date("2020-02-29")).Evaluate(Day(stored), from, from + Week3));
            }
    }

    [Fact]
    public void The_ends_of_the_calendar_do_not_overflow()
    {
        var end = DateTimeOffset.MaxValue;
        Assert.Equal(Truth.True, Rule.StillValid("d").Now3Weeks(Day("9999-12-31"))); // A common way to say "never ends".
        Assert.Equal(Truth.False, Rule.StillValid("d").Now3Weeks(Day("0001-01-02")));
        Assert.Equal(Truth.Unknown, Rule.StillValid("d").Now3Weeks(Day("0001-01-01"))); // What an unset DateOnly holds.
        Assert.Equal(Truth.Unknown, Rule.Not(Rule.StillValid("d")).Now3Weeks(Day("0001-01-01")));
        Assert.Equal(Truth.True, Rule.AgeAtLeast("d", 18).Evaluate(Day("9970-02-28"), end - Week3, end));
        Assert.Equal(Truth.False, Rule.AgeAtLeast("d", 18).Evaluate(Day("9990-02-28"), end - Week3, end)); // 18 in year 10008.
        Assert.Equal(Truth.True, Rule.AgeUnder("d", 130).Evaluate(Day("9996-02-29"), end - Week3, end));
        // The first moment of year 10000 in UTC+14 is at 10:00 UTC the day before.
        CheckChangeAtYear10000(Rule.AgeAtLeast("d", 18), Day("9982-01-01"));
        Assert.Equal(Truth.Unknown, Rule.AgeAtLeast("d", 18).Evaluate(Day("2020-01-01"), DateTimeOffset.MinValue, end));
    }

    private static void CheckChangeAtYear10000(Rule rule, UserAttributes user)
    {
        var begins = Utc("9999-12-31T10:00:00Z");
        Assert.Equal(Truth.False, rule.Evaluate(user, begins - Second, begins));
        Assert.Equal(Truth.Unknown, rule.Evaluate(user, begins, begins + Second));
    }
}
