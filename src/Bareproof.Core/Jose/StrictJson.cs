using System.Text.Json;

namespace Bareproof.Core.Jose;

public static class StrictJson
{
    private static readonly JsonDocumentOptions Options = new() { MaxDepth = 16, AllowDuplicateProperties = false };

    /// <summary>Applies section 5. The root must be an object.</summary>
    /// <exception cref="MalformedJoseException"></exception>
    public static JsonElement ParseObject(ReadOnlySpan<byte> utf8, int maxBytes)
    {
        if (utf8.Length > maxBytes) throw new MalformedJoseException("JSON is too large.");
        try
        {
            var root = JsonElement.Parse(utf8, Options);
            if (root.ValueKind != JsonValueKind.Object) throw new MalformedJoseException("JSON is not an object.");
            RequireReadableText(root);
            return root;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            throw new MalformedJoseException("Not valid JSON.");
        }
    }

    /// <summary>The text, or null if the field is missing or not text.</summary>
    internal static string? Text(JsonElement parent, string name)
    {
        try
        {
            return parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        }
        catch (InvalidOperationException) // Not an object, or text with half a surrogate pair.
        {
            return null;
        }
    }

    /// <summary>
    /// The parser lets invalid UTF-8 through, and escapes such as \ud800 alone. Both throw when the text is read, so
    /// read all of it now instead of leaving that to callers.
    /// </summary>
    private static void RequireReadableText(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                element.GetString();
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray()) RequireReadableText(item);
                break;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    _ = property.Name;
                    RequireReadableText(property.Value);
                }
                break;
        }
    }
}
