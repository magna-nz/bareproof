using System.Globalization;
using System.Text;

namespace Bareproof.Core.Rules;

/// <summary>A named rule that can be put in a credential.</summary>
public sealed class Fact
{
    private const string EuAgeProofs = "eu.europa.ec.av";

    private Fact(string element, string docType, string name, Rule rule) =>
        (Id, Name, Claim, Rule) = (element, name, new(docType, docType, element), rule);

    /// <summary>The element name, also used as the configuration ID.</summary>
    public string Id { get; }
    public string Name { get; }
    public MdocClaim Claim { get; }
    public Rule Rule { get; }

    /// <summary>The EU age fact, 1 to 99 years. Reads the attribute "birth_date".</summary>
    public static Fact AgeAtLeast(int years)
    {
        if (years is < 1 or > 99) throw new ArgumentOutOfRangeException(nameof(years), "Years are 1 to 99.");
        var digits = years.ToString("00", CultureInfo.InvariantCulture);
        return new($"age_over_{digits}", MdocClaim.AgeOver18.DocType,
            string.Create(CultureInfo.InvariantCulture, $"Over {years}"), Rule.AgeAtLeast("birth_date", years));
    }

    /// <summary>
    /// Your own fact. The element is <c>id_vVersion</c>. The document type is also the namespace.
    /// Use a new version whenever the rule changes.
    /// </summary>
    /// <param name="id">1 to 40 characters of a-z, 0-9 and _, starting with a letter.</param>
    /// <param name="version">1 to 9999.</param>
    /// <param name="docType">
    /// 3 to 100 characters, such as <c>example.city.facts.1</c>: at least two parts of a-z, 0-9 and inner hyphens, starting with a letter.
    /// Not <c>eu.europa.ec.av</c> or anything under it, which is kept for <see cref="AgeAtLeast"/>.
    /// </param>
    /// <param name="name">1 to 64 printable characters, for people to read. No invisible or text-direction characters.</param>
    public static Fact Define(string id, int version, string docType, string name, Rule rule)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(docType);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(rule);
        if (id.Length is < 1 or > 40 || !char.IsAsciiLetterLower(id[0]) || !id.All(RuleLimits.IsNameCharacter))
            throw new ArgumentException("The ID is 1 to 40 characters of a-z, 0-9 and _, starting with a letter.", nameof(id));
        if (version is < 1 or > 9999) throw new ArgumentOutOfRangeException(nameof(version), "The version is 1 to 9999.");
        if (!IsDocType(docType))
            throw new ArgumentException("The document type is 3 to 100 characters, like example.city.facts.1.", nameof(docType));
        if (IsKeptForEuAge(docType))
            throw new ArgumentException("EU age proofs cannot be redefined. Use Fact.AgeAtLeast.", nameof(docType));
        if (!IsPrintable(name)) throw new ArgumentException("The name is 1 to 64 printable characters.", nameof(name));

        return new(string.Create(CultureInfo.InvariantCulture, $"{id}_v{version}"), docType, name, rule);
    }

    internal static bool IsKeptForEuAge(string name) => name == EuAgeProofs || name.StartsWith(EuAgeProofs + ".", StringComparison.Ordinal);

    private static bool IsDocType(string text)
    {
        if (text.Length is < 3 or > 100 || !char.IsAsciiLetterLower(text[0])) return false;
        var parts = text.Split('.');
        return parts.Length >= 2 && parts.All(part => part.Length > 0 && part[0] != '-' && part[^1] != '-'
            && part.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-'));
    }

    private static bool IsPrintable(string text) =>
        text.Length is >= 1 and <= 64 && RuleLimits.IsWellFormed(text) && !string.IsNullOrWhiteSpace(text)
        && text.EnumerateRunes().All(rune => Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse
            or UnicodeCategory.OtherNotAssigned));
}
