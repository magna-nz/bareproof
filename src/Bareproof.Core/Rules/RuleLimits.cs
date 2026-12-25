using System.Globalization;
using System.Text;

namespace Bareproof.Core.Rules;

/// <summary>Checked whenever a rule is built, so also when it is read from JSON.</summary>
internal static class RuleLimits
{
    public const int MaxLevels = 8;
    public const int MaxRules = 64;
    public const int MaxYears = 130;
    public const int MaxAge = 125; // Nobody has been proved to live longer than 122 years.
    public const int MaxOneOfValues = 100;
    public const long MaxNumber = (1L << 53) - 1; // The largest that JavaScript keeps exact, so browsers read the same rule.
    private const int MaxAttributeName = 64;
    private const int MaxText = 256;

    public static void RequireAttributeName(string name, string parameter)
    {
        ArgumentNullException.ThrowIfNull(name, parameter);
        if (name.Length is < 1 or > MaxAttributeName || !name.All(IsNameCharacter))
            throw new ArgumentException("Attribute names are 1 to 64 characters of a-z, 0-9 and _.", parameter);
    }

    public static long RequireNumber(long number, string parameter) =>
        number is >= -MaxNumber and <= MaxNumber ? number : throw new ArgumentOutOfRangeException(parameter, "Numbers in a rule are at most 2^53 - 1 either side of zero.");

    public static bool IsNameCharacter(char c) => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_';

    /// <summary>1 to 256 UTF-16 characters, without half a surrogate pair, which UTF-8 cannot hold.</summary>
    public static bool IsText(string text) => text.Length is >= 1 and <= MaxText && IsWellFormed(text);

    public static void RequireText(string text, string parameter)
    {
        ArgumentNullException.ThrowIfNull(text, parameter);
        if (!IsText(text)) throw new ArgumentException("Text is 1 to 256 characters of valid Unicode.", parameter);
    }

    /// <summary>
    /// What common software stores when no date was given: .NET, Windows, SQL Server's first datetime, Access and OLE, Excel's day 0 in both its date systems, and SQL Server for empty text.
    /// 1 January 1970 is another, but too many people and events really have it.
    /// </summary>
    public static bool IsPlaceholder(DateOnly date) => date is
        { Year: 1 or 1601 or 1753 or 1900 or 1904, Month: 1, Day: 1 } or { Year: 1899, Month: 12, Day: 30 or 31 };

    /// <summary>False if it would look empty on a screen, as a lone byte order mark or zero width space does.</summary>
    public static bool HasVisibleCharacter(string text)
    {
        foreach (var character in text.EnumerateRunes())
            if (IsVisible(character)) return true;
        return false;
    }

    // Marks are drawn on another character. The listed ones count as letters or symbols in Unicode, but are blank.
    private static bool IsVisible(Rune character) =>
        !Rune.IsWhiteSpace(character)
        && Rune.GetUnicodeCategory(character) is not (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.NonSpacingMark
            or UnicodeCategory.EnclosingMark or UnicodeCategory.OtherNotAssigned)
        && character.Value is not (0x115F or 0x1160 or 0x2800 or 0x3164 or 0xFFA0);

    public static bool IsWellFormed(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (!char.IsSurrogate(text[i])) continue;
            if (i + 1 == text.Length || !char.IsSurrogatePair(text[i], text[i + 1])) return false;
            i++;
        }
        return true;
    }
}
