using Rfc4648 = System.Buffers.Text.Base64Url;

namespace Bareproof.Core.Jose;

/// <summary>Base64url without padding.</summary>
public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data) => Rfc4648.EncodeToString(data);

    /// <summary>Accepts only what <see cref="Encode"/> writes, so each value has exactly one text form.</summary>
    /// <exception cref="MalformedJoseException"></exception>
    public static byte[] Decode(string text)
    {
        try
        {
            // The platform decoder allows padding, spaces and stray low bits. Encoding again exposes all three.
            var data = Rfc4648.DecodeFromChars(text);
            if (Encode(data) == text) return data;
        }
        catch (FormatException) { }
        throw new MalformedJoseException("Not base64url without padding.");
    }
}
