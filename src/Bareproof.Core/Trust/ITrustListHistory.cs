namespace Bareproof.Core.Trust;

/// <summary>A trust list that a reader accepted.</summary>
/// <param name="ClaimsHash">SHA-256. Shows whether another list has the same sequence.</param>
public sealed record SeenTrustList(long Sequence, byte[] ClaimsHash);

/// <summary>
/// Remembers the newest trust list that any server has accepted, so that a restart does not make an older one acceptable again.
/// Must outlast every server, and must never drop an entry.
/// </summary>
public interface ITrustListHistory
{
    /// <summary>
    /// In one atomic step, saves <paramref name="seen"/> if nothing is saved or its sequence is higher, and returns what is saved afterwards.
    /// With the same sequence, what was saved first stays. Throws if it cannot be read or saved: the list is then not accepted.
    /// </summary>
    /// <param name="listId">Letters and digits. Another one for each publisher and signing key.</param>
    Task<SeenTrustList> KeepNewestAsync(string listId, SeenTrustList seen, CancellationToken ct = default);
}
