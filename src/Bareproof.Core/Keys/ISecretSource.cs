namespace Bareproof.Core.Keys;

public sealed class SecretUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Reads named secrets from a secret store. Never log what it returns.</summary>
public interface ISecretSource
{
    /// <summary>Every usable version, newest first. Never empty.</summary>
    /// <exception cref="SecretUnavailableException">Its message and inner exceptions must not contain the secret.</exception>
    ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default);
}
