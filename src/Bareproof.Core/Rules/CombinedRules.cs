using System.Text;

namespace Bareproof.Core.Rules;

/// <summary><c>All</c> or <c>Any</c>.</summary>
internal sealed class GroupRule(Rule[] parts, bool any) : Rule(parts)
{
    internal override Truth Evaluate(UserAttributes attributes, Period period)
    {
        var decisive = any ? Truth.True : Truth.False;
        var result = any ? Truth.False : Truth.True;
        foreach (var part in parts)
        {
            var answer = part.Evaluate(attributes, period);
            if (answer == decisive) return decisive;
            if (answer == Truth.Unknown) result = Truth.Unknown;
        }
        return result;
    }

    internal override void Write(StringBuilder json)
    {
        json.Append(any ? "{\"rule\":\"any\",\"rules\":[" : "{\"rule\":\"all\",\"rules\":[");
        for (var i = 0; i < parts.Length; i++)
        {
            if (i > 0) json.Append(',');
            parts[i].Write(json);
        }
        json.Append("]}");
    }
}

internal sealed class NotRule(Rule rule) : Rule([rule])
{
    public static Truth Negate(Truth answer) => answer switch
    {
        Truth.True => Truth.False,
        Truth.False => Truth.True,
        _ => Truth.Unknown,
    };

    internal override Truth Evaluate(UserAttributes attributes, Period period) => Negate(rule.Evaluate(attributes, period));

    internal override void Write(StringBuilder json)
    {
        json.Append("{\"rule\":\"not\",\"of\":");
        rule.Write(json);
        json.Append('}');
    }
}
