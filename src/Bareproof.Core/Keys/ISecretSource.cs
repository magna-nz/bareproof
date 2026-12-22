namespace Bareproof.Core.Keys;

public sealed class SecretUnavailableException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>
    /// The store answered, and has no such secret. A cached copy is then dropped at once. Leave it false for an outage or a damaged value,
    /// so that the cached copy keeps working.
    /// </summary>
    public bool IsMissing { get; init; }
}

/// <summary>Reads named secrets from a secret store. Never log what it returns.</summary>
public interface ISecretSource
{
    /// <summary>Every usable version, newest first. Never empty.</summary>
    /// <exception cref="SecretUnavailableException">Its message and inner exceptions must not contain the secret.</exception>
    ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default);
}
