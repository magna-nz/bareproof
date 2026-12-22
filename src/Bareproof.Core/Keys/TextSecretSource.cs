namespace Bareproof.Core.Keys;

/// <summary>
/// Reads secrets that something else has already loaded as text, such as .NET configuration filled from Azure Key Vault, AWS Secrets Manager,
/// Kubernetes or an environment variable: <c>new TextSecretSource(name =&gt; configuration[name])</c>.
/// </summary>
/// <remarks>
/// A secret is one or more versions in base64, newest first, separated by spaces, commas or new lines. To change one without an outage,
/// put the new version in front of the old one, and remove the old one later.
/// </remarks>
public sealed class TextSecretSource : ISecretSource
{
    private const int MaxVersions = 20;
    private static readonly char[] Separators = [' ', ',', '\r', '\n', '\t'];
    private readonly Func<string, string?> _read;

    /// <param name="read">Gives the text for a secret's name, or null. Asked every time, so it may change while the app runs.</param>
    public TextSecretSource(Func<string, string?> read)
    {
        ArgumentNullException.ThrowIfNull(read);
        _read = read;
    }

    /// <exception cref="SecretUnavailableException">There is no such secret, or it is not base64. Never quotes the secret.</exception>
    public ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ct.ThrowIfCancellationRequested();
        var parts = (_read(name) ?? "").Split(Separators, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) throw new SecretUnavailableException($"There is no secret named '{name}'.") { IsMissing = true };
        if (parts.Length > MaxVersions) throw new SecretUnavailableException($"The secret '{name}' has more than {MaxVersions} versions.");
        return ValueTask.FromResult<IReadOnlyList<byte[]>>([.. parts.Select(part => Decode(part, name))]);
    }

    private static byte[] Decode(string text, string name)
    {
        var bytes = new byte[text.Length];
        return Convert.TryFromBase64String(text, bytes, out var length)
            ? bytes[..length] : throw new SecretUnavailableException($"A version of the secret '{name}' is not base64.");
    }
}
