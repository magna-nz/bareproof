using Bareproof.Core;

namespace Bareproof.Testing;

/// <summary>The wallet would not go on. The message says what to fix, and never holds keys, tokens or credentials.</summary>
public sealed class WalletRefusedException(string message) : Exception(message);

/// <summary>What a consent screen must show.</summary>
public sealed record ConsentRequest(string Host, IReadOnlyList<ConsentFact> Facts);

public sealed record ConsentFact(MdocClaim Claim, string IssuerId);
