namespace Bareproof.Core;

public sealed class StoreFullException() : Exception("The store is full. Try again later.");

/// <summary>Short-lived server state. Several servers need a shared implementation.</summary>
public interface ITransactionStore
{
    /// <summary>Saves a value. False if the key exists. At the owner's limit, drops that owner's oldest entry.</summary>
    /// <exception cref="StoreFullException">No room is left.</exception>
    /// <param name="ownerLimit">The most entries this owner may have afterwards, at least 1. A lower limit than last time drops several.</param>
    Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default);

    /// <summary>Removes everything saved for an owner. Marks are kept.</summary>
    Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default);

    Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default);

    /// <summary>Atomically removes and returns. Never returns one entry twice, or an expired one.</summary>
    Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default);

    /// <summary>Atomically marks something used. False if already marked. Marks are never dropped before they expire.</summary>
    /// <exception cref="StoreFullException">No room is left. Never drops a mark to make room.</exception>
    Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default);
}
