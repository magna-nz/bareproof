using Bareproof.Core.Rules;
using Bareproof.Issuer.OpenId;

/// <summary>
/// Looks up one of your users. Made fresh for each question, so it can take your database context in its constructor.
/// What it returns stays on this server: only the answer to a rule goes into a credential.
/// </summary>
public sealed class UserRecords : IAttributeSource
{
    // Pretend customers. Use your database instead.
    private static readonly Dictionary<string, (DateOnly BirthDate, DateOnly Joined, bool IsActive, bool IsClosed)> Customers = new()
    {
        ["alice"] = (new DateOnly(1990, 4, 12), new DateOnly(2015, 6, 1), true, false),
        ["ben"] = (DateOnly.FromDateTime(DateTime.UtcNow).AddYears(-15), new DateOnly(2026, 1, 10), true, false),
        ["carol"] = (new DateOnly(1985, 9, 30), new DateOnly(2012, 3, 8), true, true),
    };

    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
    {
        // Null means no credentials, and no more refills.
        if (!Customers.TryGetValue(userId, out var customer) || customer.IsClosed)
        {
            return Task.FromResult<UserAttributes?>(null);
        }

        // Leave out what you don't know.
        // A missing value is never a yes.
        return Task.FromResult<UserAttributes?>(new UserAttributes()
            .Set("birth_date", customer.BirthDate)
            .Set("joined", customer.Joined)
            .Set("is_active", customer.IsActive));
    }
}
