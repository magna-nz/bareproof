namespace Bareproof.Core.Keys;

/// <summary>Secrets given in code, for tests and development.</summary>
public sealed class StaticSecretSource : ISecretSource
{
    private readonly Dictionary<string, byte[][]> _secrets;

    public StaticSecretSource(IReadOnlyDictionary<string, IReadOnlyList<byte[]>> secrets)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        foreach (var (name, versions) in secrets)
            if (!SecretVersions.AreValid(versions)) throw new ArgumentException($"The secret '{name}' has no version, or an empty one.", nameof(secrets));
        _secrets = secrets.ToDictionary(s => s.Key, s => SecretVersions.Copy(s.Value), StringComparer.Ordinal);
    }

    public ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        ct.ThrowIfCancellationRequested();
        return _secrets.TryGetValue(name, out var versions)
            ? ValueTask.FromResult<IReadOnlyList<byte[]>>(SecretVersions.Copy(versions))
            : throw new SecretUnavailableException($"There is no secret named '{name}'.");
    }
}

internal static class SecretVersions
{
    /// <summary>An empty secret would make a key that anyone can guess.</summary>
    public static bool AreValid(IReadOnlyList<byte[]>? versions) => versions is { Count: > 0 } && versions.All(v => v is { Length: > 0 });

    /// <summary>So that a caller who changes or wipes a secret does not change everyone's.</summary>
    public static byte[][] Copy(IReadOnlyList<byte[]> versions) => [.. versions.Select(v => (byte[])[.. v])];

    public static bool Same(byte[][] old, IReadOnlyList<byte[]> current) =>
        old.Length == current.Count && old.Zip(current).All(pair => pair.First.AsSpan().SequenceEqual(pair.Second));
}
