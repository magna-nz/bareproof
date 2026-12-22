using System.Text.Json;
using Bareproof.Core.Jose;

namespace Bareproof.Testing;

/// <summary>Reads required fields, and says which one is wrong.</summary>
internal static class Json
{
    public static WalletRefusedException Refuse(string message) => new(message);

    public static void Require(bool condition, string message)
    {
        if (!condition) throw Refuse(message);
    }

    public static string RequiredText(this JsonElement parent, string name, string where) =>
        StrictJson.Text(parent, name) is { Length: > 0 } text ? text : throw Refuse($"{where} has no text field '{name}'.");

    public static JsonElement Required(this JsonElement parent, string name, JsonValueKind kind, string where) =>
        parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) && value.ValueKind == kind
            ? value : throw Refuse($"{where} has no {kind.ToString().ToLowerInvariant()} field '{name}'.");

    public static bool Has(this JsonElement parent, string name) => parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out _);

    public static bool Contains(this JsonElement list, string value) =>
        list.ValueKind == JsonValueKind.Array && list.EnumerateArray().Any(v => v.ValueKind == JsonValueKind.String && v.GetString() == value);

    public static bool Contains(this JsonElement list, int value) =>
        list.ValueKind == JsonValueKind.Array && list.EnumerateArray().Any(v => v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var number) && number == value);

    public static string[] Texts(this JsonElement list, string where)
    {
        Require(list.EnumerateArray().All(v => v.ValueKind == JsonValueKind.String), $"{where} must hold only text.");
        return [.. list.EnumerateArray().Select(v => v.GetString()!)];
    }
}
