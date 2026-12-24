using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bareproof.Core.Rules;

/// <summary>
/// A yes/no question about a user. Section 8. Cannot be changed once made.
/// At most 8 levels and 64 rules, counting every <c>All</c>, <c>Any</c> and <c>Not</c>.
/// The JSON shown for each rule is published and permanent.
/// </summary>
public abstract class Rule
{
    private readonly int levels;
    private readonly int count;

    private protected Rule() => (levels, count) = (1, 1);

    private protected Rule(IReadOnlyCollection<Rule> parts)
    {
        levels = 1 + parts.Max(p => p.levels);
        count = 1 + parts.Sum(p => p.count); // Parts are within the limit and at most 63, so this cannot overflow.
        if (levels > RuleLimits.MaxLevels) throw new ArgumentException("A rule has at most 8 levels.");
        if (count > RuleLimits.MaxRules) throw new ArgumentException("A rule has at most 64 rules in total.");
    }

    /// <summary>
    /// True once the birthday has begun everywhere on Earth. 1 to 130 years. A 29 February birthday falls on 1 March in common years.
    /// Unknown while places on Earth disagree, or if the date of birth is in the future or more than 125 years ago. So 126 years or more is never true.
    /// <code>{"rule":"age_at_least","attribute":"birth_date","years":18}</code>
    /// </summary>
    public static Rule AgeAtLeast(string attribute, int years) => new AgeRule(attribute, years, under: false);

    /// <summary>
    /// True until the birthday begins anywhere on Earth. 1 to 130 years. A 29 February birthday falls on 28 February in common years.
    /// Unknown in the same cases as <see cref="AgeAtLeast"/>.
    /// <code>{"rule":"age_under","attribute":"birth_date","years":18}</code>
    /// </summary>
    public static Rule AgeUnder(string attribute, int years) => new AgeRule(attribute, years, under: true);

    /// <summary><code>{"rule":"is_true","attribute":"member"}</code></summary>
    public static Rule IsTrue(string attribute) => new IsTrueRule(attribute);

    /// <summary>
    /// Text compared exactly, including capitals, spaces and how accents are encoded. 1 to 256 characters.
    /// <code>{"rule":"equal","attribute":"city","value":"Wellington"}</code>
    /// </summary>
    public static Rule Equal(string attribute, string value) => new EqualRule(attribute, value);

    /// <summary>
    /// Text equal to one of 1 to 100 different values, compared like <see cref="Equal"/>. The order given does not matter.
    /// <code>{"rule":"one_of","attribute":"city","values":["Auckland","Wellington"]}</code>
    /// </summary>
    public static Rule OneOf(string attribute, params string[] values) => new OneOfRule(attribute, values);

    /// <summary><code>{"rule":"at_least","attribute":"points","minimum":100}</code></summary>
    public static Rule AtLeast(string attribute, long minimum) => new NumberRule(attribute, minimum, atMost: false);

    /// <summary><code>{"rule":"at_most","attribute":"points","maximum":100}</code></summary>
    public static Rule AtMost(string attribute, long maximum) => new NumberRule(attribute, maximum, atMost: true);

    /// <summary>
    /// Compares two dates. The time of day and time zones play no part.
    /// <code>{"rule":"on_or_after","attribute":"joined","date":"2020-01-31"}</code>
    /// </summary>
    public static Rule OnOrAfter(string attribute, DateOnly date) => new DateRule(attribute, date, orBefore: false);

    /// <summary>
    /// Compares two dates. The time of day and time zones play no part.
    /// <code>{"rule":"on_or_before","attribute":"joined","date":"2020-01-31"}</code>
    /// </summary>
    public static Rule OnOrBefore(string attribute, DateOnly date) => new DateRule(attribute, date, orBefore: true);

    /// <summary>
    /// The attribute is the last valid day. True if that day has not ended anywhere on Earth before the credential expires.
    /// False once it has ended everywhere, otherwise unknown.
    /// <code>{"rule":"still_valid","attribute":"licence_ends"}</code>
    /// </summary>
    public static Rule StillValid(string attribute) => new StillValidRule(attribute);

    /// <summary>
    /// False if any part is false, otherwise unknown if any is unknown. The order is kept.
    /// <code>{"rule":"all","rules":[...]}</code>
    /// </summary>
    public static Rule All(params Rule[] rules) => new GroupRule(CopyParts(rules), any: false);

    /// <summary>
    /// True if any part is true, otherwise unknown if any is unknown. The order is kept.
    /// Unknown if no single part is true for the whole period, even when they take turns.
    /// <code>{"rule":"any","rules":[...]}</code>
    /// </summary>
    public static Rule Any(params Rule[] rules) => new GroupRule(CopyParts(rules), any: true);

    /// <summary>
    /// Unknown stays unknown, so missing data never becomes a yes.
    /// <code>{"rule":"not","of":{...}}</code>
    /// </summary>
    public static Rule Not(Rule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return new NotRule(rule);
    }

    /// <summary>
    /// True only if the rule holds at every moment from <paramref name="from"/> until <paramref name="until"/>, not including
    /// <paramref name="until"/>. False only if it is false at every moment. Otherwise unknown.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="until"/> is not after <paramref name="from"/>.</exception>
    public Truth Evaluate(UserAttributes attributes, DateTimeOffset from, DateTimeOffset until)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        // Anything holds at every moment of an empty period, so there is no safe answer.
        if (until <= from) throw new ArgumentException("The period must end after it starts.", nameof(until));
        return Evaluate(attributes, new Period(from.UtcTicks, until.UtcTicks));
    }

    /// <summary>A new copy each time.</summary>
    public JsonObject ToJson() => JsonNode.Parse(CanonicalJson())!.AsObject();

    /// <summary>Refuses unknown, missing and repeated fields.</summary>
    /// <exception cref="FormatException">Unknown rule, wrong type, or over the limits.</exception>
    public static Rule FromJson(JsonElement json) => RuleReader.Read(json);

    /// <summary>
    /// SHA-256 of the canonical JSON in UTF-8: fields in the order shown for each rule, no spaces, and <c>OneOf</c> values sorted by
    /// UTF-16 code unit. Text escapes only <c>\"</c>, <c>\\</c>, <c>\b</c>, <c>\t</c>, <c>\n</c>, <c>\f</c>, <c>\r</c> and other
    /// characters below U+0020 as <c>\u00xx</c> in lower case, like RFC 8785 and JavaScript's JSON.stringify.
    /// </summary>
    public byte[] Fingerprint() => SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalJson()));

    /// <summary>The text that <see cref="Fingerprint"/> hashes. Publish exactly this.</summary>
    public string CanonicalJson()
    {
        var json = new StringBuilder();
        Write(json);
        return json.ToString();
    }

    internal abstract Truth Evaluate(UserAttributes attributes, Period period);

    internal abstract void Write(StringBuilder json);

    /// <summary>Copied first, so another thread cannot change the array after the checks.</summary>
    private static Rule[] CopyParts(Rule[] rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        Rule[] copy = [.. rules];
        if (copy.Length is < 1 or >= RuleLimits.MaxRules) throw new ArgumentException("Give 1 to 63 rules.", nameof(rules));
        if (copy.Contains(null!)) throw new ArgumentException("A rule is null.", nameof(rules));
        return copy;
    }
}
