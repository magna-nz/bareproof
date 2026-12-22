using System.Globalization;
using System.Text;
using System.Text.Json;
using Bareproof.Core.Rules;

namespace Bareproof.Core.Tests.Rules;

/// <summary>Short helpers shared by the rule tests.</summary>
internal static class RuleTesting
{
    public static readonly DateTimeOffset Now = Utc("2026-12-22T12:00:00Z");
    public static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    public static readonly Rule True = Rule.IsTrue("yes");
    public static readonly Rule False = Rule.IsTrue("no");
    public static readonly Rule Unknown = Rule.IsTrue("missing");
    public static readonly UserAttributes YesAndNo = new UserAttributes().Set("yes", true).Set("no", false);

    public static DateTimeOffset Utc(string text) => DateTimeOffset.Parse(text, CultureInfo.InvariantCulture);

    public static DateOnly Date(string text) => DateOnly.ParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture);

    public static Rule Always(Truth truth) => truth switch { Truth.True => True, Truth.False => False, _ => Unknown };

    public static Truth Now3Weeks(this Rule rule, UserAttributes attributes) => rule.Evaluate(attributes, Now, Now.AddDays(21));

    /// <summary>The answer at a single moment: a period of one tick.</summary>
    public static Truth At(this Rule rule, UserAttributes attributes, DateTimeOffset moment) => rule.Evaluate(attributes, moment, moment.AddTicks(1));

    public static Rule Read(string json)
    {
        using var document = JsonDocument.Parse(json, new() { MaxDepth = 1000 });
        return Rule.FromJson(document.RootElement);
    }

    public static string Canonical(this Rule rule) => rule.CanonicalJson();

    public static string Quote(string text) => new StringBuilder().AppendText(text).ToString();

    public static Rule Nested(int levels) => levels == 1 ? True : Rule.Not(Nested(levels - 1));

    public static string NestedJson(int levels) =>
        string.Concat(Enumerable.Repeat("{\"rule\":\"not\",\"of\":", levels - 1)) + "{\"rule\":\"is_true\",\"attribute\":\"yes\"}" + new string('}', levels - 1);
}
