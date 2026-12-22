using System.Text.Json;

namespace Bareproof.Core;

/// <summary>Reads optional fields from parsed JSON.</summary>
internal static class JsonFields
{
    private const long MaxUnixSeconds = 253_402_300_799; // The end of the year 9999.

    /// <summary>A whole number of Unix seconds. Null if missing, not a number or out of range.</summary>
    public static DateTimeOffset? Time(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt64(out var seconds) && seconds is >= 0 and <= MaxUnixSeconds
            ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;
}
