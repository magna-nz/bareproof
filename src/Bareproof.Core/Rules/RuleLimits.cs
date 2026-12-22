namespace Bareproof.Core.Rules;

/// <summary>Checked whenever a rule is built, so also when it is read from JSON.</summary>
internal static class RuleLimits
{
    public const int MaxLevels = 8;
    public const int MaxRules = 64;
    public const int MaxYears = 130;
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
