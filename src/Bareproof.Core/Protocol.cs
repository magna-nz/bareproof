namespace Bareproof.Core;

public enum MessageType : byte
{
    Credential = 1, IssuanceChallenge = 2, IssuanceRequest = 3, IssuanceResponse = 4,
    PresentationRequest = 5, PresentationResponse = 6, IssuerKeySet = 7,
}

public static class Protocol
{
    /// <summary>First byte of every message. A future zero-knowledge proof type gets its own version.</summary>
    public const byte Version = 1;
    public const int NonceSize = 32;
    public const int KeyIdSize = 32;
    public const int MaxBatchSize = 50;
    public const int MaxNameLength = 255;
    public const long SecondsPerDay = 86_400;
    public const int MaxCredentialLifetimeDays = 90;

    /// <summary>
    /// The only expiry an issuer may use at a given moment: whole days, so everyone issued a claim that day shares it.
    /// Clients recompute it, so an issuer cannot mark a user with an unusual date.
    /// </summary>
    public static long ExpiryFor(long issuedAt, int lifetimeDays) => (issuedAt / SecondsPerDay + 1 + lifetimeDays) * SecondsPerDay;

    /// <summary>Checks that a credential lifetime is 1-90 days.</summary>
    public static int RequireLifetimeDays(int days) => days is >= 1 and <= MaxCredentialLifetimeDays
        ? days : throw new ArgumentException($"Credential lifetime must be 1-{MaxCredentialLifetimeDays} days.");

    /// <summary>Checks that a challenge or request lasts between one second and one hour.</summary>
    public static void RequireChallengeLifetime(TimeSpan lifetime)
    {
        if (lifetime < TimeSpan.FromSeconds(1) || lifetime > TimeSpan.FromHours(1))
            throw new ArgumentException("Challenge lifetime must be between one second and one hour.");
    }

    /// <summary>Checks an issuer ID, claim or audience: 1-255 printable ASCII characters, no spaces.</summary>
    public static string RequireName(string value, string what)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxNameLength || value.Any(c => c is < '\x21' or > '\x7e'))
            throw new ArgumentException($"{what} must be 1-{MaxNameLength} printable ASCII characters without spaces.");
        return value;
    }
}
