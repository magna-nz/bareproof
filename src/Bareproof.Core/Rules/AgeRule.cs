using System.Text;

namespace Bareproof.Core.Rules;

internal sealed class AgeRule : Rule
{
    private readonly string attribute;
    private readonly int years;
    private readonly bool under;

    public AgeRule(string attribute, int years, bool under)
    {
        RuleLimits.RequireAttributeName(attribute, nameof(attribute));
        if (years is < 1 or > RuleLimits.MaxYears) throw new ArgumentOutOfRangeException(nameof(years), "Years are 1 to 130.");
        (this.attribute, this.years, this.under) = (attribute, years, under);
    }

    internal override Truth Evaluate(UserAttributes attributes, Period period)
    {
        if (!attributes.TryGet(attribute, out DateOnly born) || RuleLimits.IsPlaceholder(born) || IsImpossible(born, period)) return Truth.Unknown;

        // 28 February before 1 March: a leap day birthday is in doubt for a day longer.
        var reached = period.IsPast(
            Earth.DayBeginsAnywhere(Birthday(born, years, leapDayInMarch: false)),
            Earth.DayBeginsEverywhere(Birthday(born, years, leapDayInMarch: true)));
        return under ? NotRule.Negate(reached) : reached;
    }

    /// <summary>Born on a date that has begun nowhere yet, or that is more than 125 years ago everywhere, at any moment of the period.</summary>
    private static bool IsImpossible(DateOnly born, Period period) =>
        period.From < Earth.DayBeginsAnywhere(born.DayNumber)
        || period.Until > Earth.DayBeginsEverywhere(Birthday(born, RuleLimits.MaxAge, leapDayInMarch: true) + 1);

    private static int Birthday(DateOnly born, int years, bool leapDayInMarch)
    {
        const int cycleYears = 400, cycleDays = 146_097; // The calendar repeats. Keeps years after 9999 in range.
        var year = born.Year + years;
        var cycles = year > DateOnly.MaxValue.Year ? 1 : 0;
        year -= cycles * cycleYears;
        var missingLeapDay = born is { Month: 2, Day: 29 } && !DateTime.IsLeapYear(year);
        var date = new DateOnly(year, born.Month, missingLeapDay ? 28 : born.Day);
        return date.DayNumber + (missingLeapDay && leapDayInMarch ? 1 : 0) + cycles * cycleDays;
    }

    internal override void Write(StringBuilder json) =>
        json.Begin(under ? "age_under" : "age_at_least", attribute).Append(",\"years\":").Append(years).Append('}');
}
