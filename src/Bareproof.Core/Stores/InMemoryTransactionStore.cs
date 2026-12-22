namespace Bareproof.Core;

/// <summary>Single-process implementation. Values and marks have separate keys, but share the capacity.</summary>
public sealed class InMemoryTransactionStore : ITransactionStore
{
    private sealed record Entry(string Owner, byte[] Value, DateTimeOffset ExpiresAt);

    private readonly TimeProvider _clock;
    private readonly int _capacity;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Entry> _entries = [];
    private readonly Dictionary<string, List<string>> _keysByOwner = []; // Oldest first.
    private readonly HashSet<string> _marks = [];
    private readonly SortedSet<(DateTimeOffset ExpiresAt, bool IsMark, string Key)> _byExpiry = [];

    public InMemoryTransactionStore(TimeProvider? clock = null, int capacity = 100_000)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _clock = clock ?? TimeProvider.System;
        _capacity = capacity;
    }

    public Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(ownerLimit, 1);
        var (ownerId, id) = (Convert.ToHexString(owner), Convert.ToHexString(key));
        lock (_lock)
        {
            RemoveExpired();
            if (_entries.ContainsKey(id)) return Task.FromResult(false);
            if (_keysByOwner.TryGetValue(ownerId, out var mine))
                while (mine.Count >= ownerLimit) RemoveEntry(mine[0]);
            RequireRoom();

            _entries.Add(id, new Entry(ownerId, [.. value], expiresAt));
            _byExpiry.Add((expiresAt, false, id));
            if (!_keysByOwner.TryGetValue(ownerId, out mine)) _keysByOwner[ownerId] = mine = [];
            mine.Add(id);
            return Task.FromResult(true);
        }
    }

    public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default)
    {
        lock (_lock)
        {
            if (_keysByOwner.TryGetValue(Convert.ToHexString(owner), out var mine))
                foreach (var id in mine.ToArray()) RemoveEntry(id);
        }
        return Task.CompletedTask;
    }

    public Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default)
    {
        lock (_lock)
        {
            RemoveExpired();
            return Task.FromResult<byte[]?>(_entries.TryGetValue(Convert.ToHexString(key), out var entry) ? [.. entry.Value] : null);
        }
    }

    public Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        lock (_lock)
        {
            RemoveExpired();
            return Task.FromResult(RemoveEntry(Convert.ToHexString(key))?.Value);
        }
    }

    public Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        var id = Convert.ToHexString(key);
        lock (_lock)
        {
            RemoveExpired();
            if (_marks.Contains(id)) return Task.FromResult(false);
            RequireRoom();
            _marks.Add(id);
            _byExpiry.Add((expiresAt, true, id));
            return Task.FromResult(true);
        }
    }

    private void RequireRoom()
    {
        if (_entries.Count + _marks.Count >= _capacity) throw new StoreFullException();
    }

    private void RemoveExpired()
    {
        var now = _clock.GetUtcNow();
        while (_byExpiry.Count > 0 && _byExpiry.Min is var next && next.ExpiresAt <= now)
        {
            if (next.IsMark) _marks.Remove(next.Key);
            else RemoveEntry(next.Key);
            _byExpiry.Remove(next);
        }
    }

    private Entry? RemoveEntry(string id)
    {
        if (!_entries.Remove(id, out var entry)) return null;
        _byExpiry.Remove((entry.ExpiresAt, false, id));
        var mine = _keysByOwner[entry.Owner];
        mine.Remove(id);
        if (mine.Count == 0) _keysByOwner.Remove(entry.Owner);
        return entry;
    }
}
