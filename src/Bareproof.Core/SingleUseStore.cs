using System.Security.Cryptography;
using System.Text;

namespace Bareproof.Core;

/// <summary>The store is full. Return "try again later" (HTTP 503).</summary>
public sealed class ChallengeStoreFullException() : Exception("Too many outstanding challenges. Try again later.");

/// <summary>Holds outstanding challenges on a server. Multi-server deployments need a shared implementation.</summary>
public interface ISingleUseStore
{
    /// <param name="owner">Who the challenge is for. Cap outstanding entries per owner, dropping that owner's oldest, so one visitor cannot fill the store.</param>
    /// <exception cref="ChallengeStoreFullException">No room is left.</exception>
    Task PutAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, CancellationToken ct = default);

    /// <summary>Atomically removes and returns the value. Must never return the same entry twice, or an expired one.</summary>
    Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default);
}

/// <summary>Keeps issuers and verifiers, and different sites, apart when they share one store.</summary>
public sealed class ChallengeScope(string role, string partyId)
{
    public byte[] Key(byte[] nonce) => new WireWriter().Text(role).Text(partyId).Bytes(nonce).ToArray();

    public byte[] Owner(string sessionId) => new WireWriter().Text(role).Text(partyId).Bytes(HashSession(sessionId)).ToArray();

    /// <summary>Session IDs are secrets, so only their hash is stored.</summary>
    public static byte[] HashSession(string sessionId) => SHA256.HashData(Encoding.UTF8.GetBytes(sessionId));
}

/// <summary>Single-process implementation.</summary>
public sealed class InMemorySingleUseStore(TimeProvider? clock = null, int capacity = 100_000, int maxPerOwner = 5) : ISingleUseStore
{
    private sealed record Entry(string Owner, byte[] Value, DateTimeOffset ExpiresAt);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Entry> _entries = [];
    private readonly Dictionary<string, List<string>> _keysByOwner = [];
    private readonly SortedSet<(DateTimeOffset ExpiresAt, string Key)> _byExpiry = [];

    public Task PutAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        var (ownerId, id) = (Convert.ToHexString(owner), Convert.ToHexString(key));
        lock (_lock)
        {
            var now = _clock.GetUtcNow();
            while (_byExpiry.Count > 0 && _byExpiry.Min.ExpiresAt <= now) Remove(_byExpiry.Min.Key);
            if (_entries.ContainsKey(id)) throw new InvalidOperationException("Challenge already exists.");
            if (_keysByOwner.TryGetValue(ownerId, out var mine) && mine.Count >= maxPerOwner) Remove(mine[0]);
            if (_entries.Count >= capacity) throw new ChallengeStoreFullException();

            _entries.Add(id, new Entry(ownerId, value, expiresAt));
            _byExpiry.Add((expiresAt, id));
            if (!_keysByOwner.TryGetValue(ownerId, out mine)) _keysByOwner[ownerId] = mine = [];
            mine.Add(id);
        }
        return Task.CompletedTask;
    }

    public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        lock (_lock)
        {
            var entry = Remove(Convert.ToHexString(key));
            return Task.FromResult(entry is not null && entry.ExpiresAt > _clock.GetUtcNow() ? entry.Value : null);
        }
    }

    private Entry? Remove(string id)
    {
        if (!_entries.Remove(id, out var entry)) return null;
        _byExpiry.Remove((entry.ExpiresAt, id));
        var mine = _keysByOwner[entry.Owner];
        mine.Remove(id);
        if (mine.Count == 0) _keysByOwner.Remove(entry.Owner);
        return entry;
    }
}
