using System.Collections.Immutable;

namespace Bareproof.Core.Rules;

/// <summary>
/// What the issuer knows about one user. Never leaves the issuer.
/// Cannot be changed: each <c>Set</c> returns a new copy, so use its result.
/// A shared starting set can therefore never carry one user's values to another.
/// </summary>
public sealed class UserAttributes
{
    private readonly ImmutableDictionary<string, object> values;

    public UserAttributes() : this(ImmutableDictionary.Create<string, object>(StringComparer.Ordinal)) { }

    private UserAttributes(ImmutableDictionary<string, object> values) => this.values = values;

    /// <summary>Text that looks blank, or is longer than a rule can hold, counts as unknown. Leave out stand-ins such as "N/A": they are real text.</summary>
    /// <exception cref="ArgumentException">The name is not allowed, or is already set.</exception>
    public UserAttributes Set(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return With(name, value);
    }

    /// <summary>Leave out a number you do not know: 0 is a real value.</summary>
    /// <exception cref="ArgumentException">The name is not allowed, or is already set.</exception>
    public UserAttributes Set(string name, long value) => With(name, value);

    /// <summary>Leave out an answer you do not know: false is a real value, so <c>Not</c> makes it a yes.</summary>
    /// <exception cref="ArgumentException">The name is not allowed, or is already set.</exception>
    public UserAttributes Set(string name, bool value) => With(name, value);

    /// <summary>
    /// Leave out a date you do not know. Common stand-ins count as unknown: <c>default(DateOnly)</c> and 1900-01-01 are two. But 1970-01-01 is a real birthday
    /// too, so it counts as one.
    /// </summary>
    /// <exception cref="ArgumentException">The name is not allowed, or is already set.</exception>
    public UserAttributes Set(string name, DateOnly value) => With(name, value);

    /// <summary>Attribute names only, so values are not logged by accident.</summary>
    public override string ToString() => $"UserAttributes({string.Join(", ", values.Keys.Order(StringComparer.Ordinal))})";

    /// <summary>False if the attribute is missing or has another type.</summary>
    internal bool TryGet<T>(string name, out T value)
    {
        if (values.TryGetValue(name, out var found) && found is T typed)
        {
            value = typed;
            return true;
        }
        value = default!;
        return false;
    }

    // The messages leave the name out too: swapped arguments would put a value there.
    private UserAttributes With(string name, object value)
    {
        RuleLimits.RequireAttributeName(name, nameof(name));
        // Otherwise a caller who ignores the result of a second Set would go on using the old value.
        if (values.ContainsKey(name)) throw new ArgumentException("This attribute is already set.", nameof(name));
        return new(values.Add(name, value));
    }
}
