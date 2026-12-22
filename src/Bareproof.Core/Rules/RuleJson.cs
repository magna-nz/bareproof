using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Bareproof.Core.Rules;

/// <summary>Writes the canonical form. See <see cref="Rule.Fingerprint"/>.</summary>
internal static class RuleJson
{
    public const string DateFormat = "yyyy-MM-dd";

    public static StringBuilder Begin(this StringBuilder json, string rule, string attribute) =>
        json.Append("{\"rule\":\"").Append(rule).Append("\",\"attribute\":\"").Append(attribute).Append('"');

    public static StringBuilder AppendText(this StringBuilder json, string text)
    {
        json.Append('"');
        foreach (var c in text)
        {
            _ = c switch
            {
                '"' => json.Append("\\\""),
                '\\' => json.Append(@"\\"),
                '\b' => json.Append("\\b"),
                '\t' => json.Append("\\t"),
                '\n' => json.Append("\\n"),
                '\f' => json.Append("\\f"),
                '\r' => json.Append("\\r"),
                < ' ' => json.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)),
                _ => json.Append(c),
            };
        }
        return json.Append('"');
    }
}

/// <summary>Reads one JSON object. Every field must be used exactly once.</summary>
internal sealed class RuleReader
{
    private readonly Dictionary<string, JsonElement> unread = new(StringComparer.Ordinal);
    private readonly int level;

    private RuleReader(JsonElement json, int level)
    {
        // Checked on the way down, so deep JSON cannot exhaust the stack.
        if (level > RuleLimits.MaxLevels) throw new FormatException("A rule has at most 8 levels.");
        if (json.ValueKind != JsonValueKind.Object) throw new FormatException("A rule must be a JSON object.");
        this.level = level;
        foreach (var field in json.EnumerateObject())
            if (!unread.TryAdd(field.Name, field.Value)) throw new FormatException("A field is repeated.");
    }

    public static Rule Read(JsonElement json)
    {
        try
        {
            return Read(json, level: 1);
        }
        catch (ArgumentException e) // A limit.
        {
            throw new FormatException("A value in the rule is not allowed, or the rule is too large.", e);
        }
        catch (InvalidOperationException e) // Text with half a surrogate pair.
        {
            throw new FormatException("Text in the rule is not valid Unicode.", e);
        }
    }

    private static Rule Read(JsonElement json, int level)
    {
        var fields = new RuleReader(json, level);
        var rule = fields.ReadRule();
        if (fields.unread.Count > 0) throw new FormatException("The rule has an unknown field.");
        return rule;
    }

    private Rule ReadRule() => Text("rule") switch
    {
        "age_at_least" => Rule.AgeAtLeast(Text("attribute"), Years()),
        "age_under" => Rule.AgeUnder(Text("attribute"), Years()),
        "is_true" => Rule.IsTrue(Text("attribute")),
        "equal" => Rule.Equal(Text("attribute"), Text("value")),
        "one_of" => Rule.OneOf(Text("attribute"), Texts("values")),
        "at_least" => Rule.AtLeast(Text("attribute"), Number("minimum")),
        "at_most" => Rule.AtMost(Text("attribute"), Number("maximum")),
        "on_or_after" => Rule.OnOrAfter(Text("attribute"), Date("date")),
        "on_or_before" => Rule.OnOrBefore(Text("attribute"), Date("date")),
        "still_valid" => Rule.StillValid(Text("attribute")),
        "all" => Rule.All(Rules("rules")),
        "any" => Rule.Any(Rules("rules")),
        "not" => Rule.Not(Read(Take("of"), level + 1)),
        _ => throw new FormatException("Unknown rule."),
    };

    private JsonElement Take(string name) =>
        unread.Remove(name, out var value) ? value : throw new FormatException($"The field \"{name}\" is missing.");

    private string Text(string name) => AsText(Take(name));

    private static string AsText(JsonElement value) =>
        value.ValueKind == JsonValueKind.String ? value.GetString()! : throw new FormatException("A field must be text.");

    private string[] Texts(string name) => [.. Items(name, RuleLimits.MaxOneOfValues).Select(AsText)];

    private Rule[] Rules(string name) => [.. Items(name, RuleLimits.MaxRules).Select(item => Read(item, level + 1))];

    private JsonElement.ArrayEnumerator Items(string name, int max)
    {
        var array = Take(name);
        if (array.ValueKind != JsonValueKind.Array) throw new FormatException("A field must be a list.");
        if (array.GetArrayLength() > max) throw new FormatException("A list is too long.");
        return array.EnumerateArray();
    }

    /// <summary>One way to write each number: no fraction, exponent or "-0".</summary>
    private long Number(string name)
    {
        var value = Take(name);
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            && value.GetRawText() == number.ToString(CultureInfo.InvariantCulture)) return number;
        throw new FormatException("A field must be a whole number of at most 64 bits.");
    }

    private int Years() => Number("years") is >= 1 and <= RuleLimits.MaxYears and var years
        ? (int)years : throw new FormatException("Years are 1 to 130.");

    private DateOnly Date(string name) =>
        DateOnly.TryParseExact(Text(name), RuleJson.DateFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? date : throw new FormatException("A date must be a real day written like 2020-01-31.");
}
