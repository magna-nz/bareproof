using Bareproof.Core.Trust;

namespace Bareproof.Core.Tests.Support;

/// <summary>Plays storage that outlives the servers in a test.</summary>
internal sealed class MemoryHistory : ITrustListHistory
{
    private readonly Lock _lock = new();
    public Dictionary<string, SeenTrustList> Saved { get; } = [];
    public Exception? Failure { get; set; }

    public Task<SeenTrustList> KeepNewestAsync(string listId, SeenTrustList seen, CancellationToken ct = default)
    {
        lock (_lock)
        {
            if (Failure is not null) return Task.FromException<SeenTrustList>(Failure);
            if (!Saved.TryGetValue(listId, out var saved) || seen.Sequence > saved.Sequence) Saved[listId] = saved = seen;
            return Task.FromResult(saved);
        }
    }
}
