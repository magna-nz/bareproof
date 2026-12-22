namespace Bareproof.Core.Jose;

/// <summary>Bad base64url, JSON, JWT or JWK.</summary>
public sealed class MalformedJoseException(string message) : Exception(message);
