namespace Bareproof.Core.Keys;

/// <summary>A signing key, or the service that holds it, cannot be used now.</summary>
/// <remarks>The libraries write the message to your logs, never to a wallet or a health page. If you throw this from your own key, keep secrets and user data out of it.</remarks>
public sealed class SigningKeyException(string message, Exception? inner = null) : Exception(message, inner);
