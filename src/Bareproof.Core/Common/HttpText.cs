using System.Text;

namespace Bareproof.Core;

/// <summary>Not a form we accept.</summary>
internal sealed class MalformedFormException(string message) : Exception(message);

/// <summary>Strict reading of request headers and forms.</summary>
internal static class HttpText
{
    public const string Json = "application/json";
    public const string Form = "application/x-www-form-urlencoded";

    private const int MaxFields = 64;
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>
    /// Ignores parameters such as charset. Accepts the type sent twice, because Multipaz does that, but only if both are the same type.
    /// </summary>
    public static bool IsType(string? header, string mediaType) =>
        header is { Length: <= 1024 } && header.Split(',').All(part => part.Split(';', 2)[0].Trim().Equals(mediaType, StringComparison.OrdinalIgnoreCase));

    /// <exception cref="MalformedFormException">Too large, a repeated field, a bad escape or invalid UTF-8.</exception>
    public static Dictionary<string, string> ParseForm(ReadOnlySpan<byte> body, int maxBytes)
    {
        if (body.Length > maxBytes) throw new MalformedFormException("The form is too large.");
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (body.IsEmpty) return fields;

        var count = 0;
        foreach (var range in body.Split((byte)'&'))
        {
            // Counted, so that a body full of & cannot make us do much work.
            if (++count > MaxFields) throw new MalformedFormException("The form has too many fields.");
            var field = body[range];
            var separator = field.IndexOf((byte)'=');
            if (separator < 0) throw new MalformedFormException("A field has no value.");
            if (!fields.TryAdd(Decode(field[..separator]), Decode(field[(separator + 1)..]))) throw new MalformedFormException("A field is repeated.");
        }
        return fields;
    }

    private static string Decode(ReadOnlySpan<byte> text)
    {
        var bytes = new byte[text.Length];
        var length = 0;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '+') c = (byte)' ';
            else if (c == '%')
            {
                if (i + 2 >= text.Length || Hex(text[i + 1]) is not { } high || Hex(text[i + 2]) is not { } low)
                    throw new MalformedFormException("A field has a bad escape.");
                c = (byte)(high << 4 | low);
                i += 2;
            }
            bytes[length++] = c;
        }

        try
        {
            return StrictUtf8.GetString(bytes, 0, length);
        }
        catch (DecoderFallbackException)
        {
            throw new MalformedFormException("A field is not valid UTF-8.");
        }
    }

    private static int? Hex(byte c) => char.IsAsciiHexDigit((char)c) ? Convert.ToInt32(((char)c).ToString(), 16) : null;
}
