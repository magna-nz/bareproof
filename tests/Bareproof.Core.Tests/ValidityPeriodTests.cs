using Bareproof.Core.Mdoc;

namespace Bareproof.Core.Tests;

public class ValidityPeriodTests
{
    private static readonly DateTimeOffset Monday = Utc("2026-12-21T00:00:00Z");
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Allowance = TimeSpan.FromMinutes(5);

    private static DateTimeOffset Utc(string text) => DateTimeOffset.Parse(text, System.Globalization.CultureInfo.InvariantCulture);

    [Theory]
    [InlineData("2026-12-20T23:59:59Z", "2026-12-14T00:00:00Z")]
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z")]
    [InlineData("2026-12-21T00:00:01Z", "2026-12-21T00:00:00Z")]
    [InlineData("2026-12-27T23:59:59.999Z", "2026-12-21T00:00:00Z")]
    [InlineData("2026-12-21T01:00:00+02:00", "2026-12-14T00:00:00Z")] // Still Sunday in UTC.
    [InlineData("2027-01-01T12:00:00Z", "2026-12-28T00:00:00Z")] // Across a new year.
    [InlineData("1970-01-05T00:00:00Z", "1970-01-05T00:00:00Z")]
    [InlineData("1970-01-04T23:59:59Z", "1969-12-29T00:00:00Z")]
    [InlineData("1969-12-28T23:59:59.5Z", "1969-12-22T00:00:00Z")]
    public void Starts_on_monday_at_midnight_utc(string now, string start)
    {
        var period = ValidityPeriod.For(Utc(now), 2);
        Assert.Equal(DayOfWeek.Monday, period.ValidFrom.UtcDateTime.DayOfWeek);
        Assert.Equal(Utc(start), period.ValidFrom);
        Assert.Equal(period.ValidFrom, period.Signed);
        Assert.Equal(Utc(start).AddDays(21), period.ValidUntil);
    }

    [Theory]
    [InlineData(1, 14)]
    [InlineData(2, 21)]
    [InlineData(12, 91)]
    public void Lasts_the_lifetime_and_one_week_more(int lifetime, int days)
    {
        var period = ValidityPeriod.For(Monday, lifetime);
        Assert.Equal(Monday.AddDays(days), period.ValidUntil);
        Assert.True(period.IsExpectedAt(Monday, lifetime));
    }

    [Theory]
    [InlineData(int.MinValue)]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(13)]
    [InlineData(int.MaxValue)]
    public void Refuses_a_lifetime_outside_1_to_12(int lifetime)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => ValidityPeriod.For(Monday, lifetime));
        // Exactly the dates that lifetime would give, so only the limit can refuse them.
        var period = new ValidityPeriod(Monday, Monday, Monday.AddDays(Math.Clamp(lifetime, -1, 13) * 7 + 7));
        Assert.False(period.IsExpectedAt(Monday, lifetime));
    }

    [Fact]
    public void Everyone_gets_the_same_dates_all_week()
    {
        var periods = Enumerable.Range(0, 7 * 24).Select(hour => ValidityPeriod.For(Monday.AddHours(hour), 2));
        Assert.Single(periods.Distinct());
    }

    [Fact]
    public void Next_weeks_dates_are_accepted_from_5_minutes_before()
    {
        var next = ValidityPeriod.For(Monday, 2);
        Assert.False(next.IsExpectedAt(Monday - Allowance - Second, 2));
        Assert.True(next.IsExpectedAt(Monday - Allowance, 2));
        Assert.True(next.IsExpectedAt(Monday - Second, 2));
        Assert.True(next.IsExpectedAt(Monday, 2));
        Assert.True(next.IsExpectedAt(Monday + Second, 2));
    }

    [Fact]
    public void Last_weeks_dates_are_accepted_until_5_minutes_after()
    {
        var last = ValidityPeriod.For(Monday - Second, 2);
        Assert.True(last.IsExpectedAt(Monday - Second, 2));
        Assert.True(last.IsExpectedAt(Monday, 2));
        Assert.True(last.IsExpectedAt(Monday + Second, 2));
        Assert.True(last.IsExpectedAt(Monday + Allowance - Second, 2));
        Assert.False(last.IsExpectedAt(Monday + Allowance, 2));
    }

    [Fact]
    public void Any_other_date_is_unexpected()
    {
        var now = Monday.AddDays(2);
        var good = ValidityPeriod.For(now, 2);
        Assert.True(good.IsExpectedAt(now, 2));

        Assert.False(good.IsExpectedAt(now, 1));
        Assert.False(good.IsExpectedAt(now, 3));
        Assert.False(good.IsExpectedAt(now.AddDays(7), 2));
        Assert.False(good.IsExpectedAt(now.AddDays(-7), 2));
        Assert.False((good with { Signed = good.Signed + Second }).IsExpectedAt(now, 2));
        Assert.False((good with { ValidFrom = good.ValidFrom - Second }).IsExpectedAt(now, 2));
        Assert.False((good with { ValidUntil = good.ValidUntil + Second }).IsExpectedAt(now, 2));
        Assert.False((good with { ValidUntil = good.ValidUntil.AddTicks(1) }).IsExpectedAt(now, 2));
    }
}
