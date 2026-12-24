using System.Globalization;
using System.Text;

namespace Bareproof.Core.Rules;

/// <summary>A rule about one attribute. Unknown if it is missing, blank or has another type.</summary>
internal abstract class AttributeRule<T> : Rule
{
    private protected AttributeRule(string attribute)
    {
        RuleLimits.RequireAttributeName(attribute, nameof(attribute));
        Attribute = attribute;
    }

    protected string Attribute { get; }

    internal sealed override Truth Evaluate(UserAttributes attributes, Period period) =>
        attributes.TryGet(Attribute, out T value) && !IsBlank(value) ? Check(value, period) : Truth.Unknown;

    // Apps often hold "not filled in" as blank text or as a date that nobody chose. Neither may become a yes, even inside Not.
    private static bool IsBlank(T value) => value switch
    {
        DateOnly date => RuleLimits.IsPlaceholder(date),
        string text => !RuleLimits.HasVisibleCharacter(text),
        _ => false,
    };

    private protected abstract Truth Check(T value, Period period);

    private protected static Truth Is(bool answer) => answer ? Truth.True : Truth.False;
}

internal sealed class IsTrueRule(string attribute) : AttributeRule<bool>(attribute)
{
    private protected override Truth Check(bool value, Period period) => Is(value);

    internal override void Write(StringBuilder json) => json.Begin("is_true", Attribute).Append('}');
}

internal sealed class EqualRule : AttributeRule<string>
{
    private readonly string expected;

    public EqualRule(string attribute, string value) : base(attribute)
    {
        RuleLimits.RequireText(value, nameof(value));
        expected = value;
    }

    private protected override Truth Check(string value, Period period) =>
        RuleLimits.IsText(value) ? Is(string.Equals(value, expected, StringComparison.Ordinal)) : Truth.Unknown;

    internal override void Write(StringBuilder json) =>
        json.Begin("equal", Attribute).Append(",\"value\":").AppendText(expected).Append('}');
}

internal sealed class OneOfRule : AttributeRule<string>
{
    private readonly string[] sorted;

    public OneOfRule(string attribute, string[] values) : base(attribute)
    {
        ArgumentNullException.ThrowIfNull(values);
        sorted = [.. values];
        if (sorted.Length is < 1 or > RuleLimits.MaxOneOfValues) throw new ArgumentException("Give 1 to 100 values.", nameof(values));
        foreach (var value in sorted) RuleLimits.RequireText(value, nameof(values));
        Array.Sort(sorted, StringComparer.Ordinal);
        if (sorted.Distinct(StringComparer.Ordinal).Count() != sorted.Length) throw new ArgumentException("A value is repeated.", nameof(values));
    }

    private protected override Truth Check(string value, Period period) =>
        RuleLimits.IsText(value) ? Is(sorted.Contains(value, StringComparer.Ordinal)) : Truth.Unknown;

    internal override void Write(StringBuilder json)
    {
        json.Begin("one_of", Attribute).Append(",\"values\":[");
        for (var i = 0; i < sorted.Length; i++) json.Append(i == 0 ? "" : ",").AppendText(sorted[i]);
        json.Append("]}");
    }
}

internal sealed class NumberRule(string attribute, long limit, bool atMost) : AttributeRule<long>(attribute)
{
    private readonly long limit = RuleLimits.RequireNumber(limit, nameof(limit));

    private protected override Truth Check(long value, Period period) => Is(atMost ? value <= limit : value >= limit);

    internal override void Write(StringBuilder json) =>
        json.Begin(atMost ? "at_most" : "at_least", Attribute).Append(atMost ? ",\"maximum\":" : ",\"minimum\":")
            .Append(limit.ToString(CultureInfo.InvariantCulture)).Append('}');
}

internal sealed class DateRule(string attribute, DateOnly date, bool orBefore) : AttributeRule<DateOnly>(attribute)
{
    private protected override Truth Check(DateOnly value, Period period) => Is(orBefore ? value <= date : value >= date);

    internal override void Write(StringBuilder json) =>
        json.Begin(orBefore ? "on_or_before" : "on_or_after", Attribute).Append(",\"date\":\"")
            .Append(date.ToString(RuleJson.DateFormat, CultureInfo.InvariantCulture)).Append("\"}");
}

internal sealed class StillValidRule(string attribute) : AttributeRule<DateOnly>(attribute)
{
    private protected override Truth Check(DateOnly lastDay, Period period)
    {
        var dayAfter = lastDay.DayNumber + 1;
        return NotRule.Negate(period.IsPast(Earth.DayBeginsAnywhere(dayAfter), Earth.DayBeginsEverywhere(dayAfter)));
    }

    internal override void Write(StringBuilder json) => json.Begin("still_valid", Attribute).Append('}');
}
