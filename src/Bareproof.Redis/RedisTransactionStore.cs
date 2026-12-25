using System.Globalization;
using System.Text.RegularExpressions;
using Bareproof.Core;
using Bareproof.Core.Trust;
using StackExchange.Redis;

namespace Bareproof.Redis;

public sealed record RedisStoreOptions
{
    /// <summary>Letters, digits, dots, dashes and underscores. Apps that share one Redis but not their data need different ones.</summary>
    public string KeyPrefix { get; init; } = "bareproof";
    /// <summary>Set only if your Redis cannot report its eviction policy and you have checked yourself that it is <c>noeviction</c>.</summary>
    public bool SkipEvictionCheck { get; init; }
}

/// <summary>
/// Shared storage in Redis 6.2 or later, or Valkey. Safe to share between requests, and between any number of servers.
/// <para>
/// Redis must use the <c>noeviction</c> policy. With any other it may drop a mark to make room, and something already used would work again.
/// The store checks this, and refuses to work otherwise. Turn on persistence for the same reason.
/// </para>
/// <para>It can also be the <see cref="TrustListSource.History"/> of a trust list. Only that is kept without an end.</para>
/// </summary>
/// <remarks>All keys share one hash tag, so a cluster keeps them on one node. Each change is one script or command, so it is atomic.</remarks>
public sealed partial class RedisTransactionStore : ITransactionStore, ITrustListHistory
{
    private static readonly TimeSpan PolicyCheckedFor = TimeSpan.FromMinutes(5);

    // A key may expire and be added again by another owner, so an entry belongs to an owner only if it says so.
    private const string OwnsEntry = """
        local function owns(id) return redis.call('HGET', ARGV[1] .. id, 'o') == KEYS[1] end
        """;

    private const string Add = OwnsEntry + """

        local owner, entry, id, limit = KEYS[1], KEYS[2], ARGV[2], tonumber(ARGV[4])
        if redis.call('EXISTS', entry) == 1 then return 0 end
        -- First, because Redis refuses a write when it is full only if the script has not changed anything yet.
        redis.call('HSET', entry, 'v', ARGV[3], 'o', owner)
        redis.call('LREM', owner, 0, id)
        local live = {}
        for _, old in ipairs(redis.call('LRANGE', owner, 0, -1)) do
          if owns(old) then live[#live + 1] = old else redis.call('LREM', owner, 0, old) end
        end
        for i = 1, #live - limit + 1 do
          redis.call('DEL', ARGV[1] .. live[i])
          redis.call('LREM', owner, 0, live[i])
        end
        local left = redis.call('PTTL', owner)
        redis.call('PEXPIREAT', entry, ARGV[5])
        local life = redis.call('PTTL', entry)
        -- Already past by Redis's clock, so the entry is gone and there is nothing to list.
        if life == -2 then return 1 end
        redis.call('RPUSH', owner, id)
        -- Only ever later. A time in the past would delete the list, and every entry would be lost from it.
        if life > left then redis.call('PEXPIREAT', owner, ARGV[5]) end
        return 1
        """;

    private const string RemoveOwner = OwnsEntry + """

        for _, id in ipairs(redis.call('LRANGE', KEYS[1], 0, -1)) do
          if owns(id) then redis.call('DEL', ARGV[1] .. id) end
        end
        redis.call('DEL', KEYS[1])
        """;

    private const string Take = """
        local found = redis.call('HMGET', KEYS[1], 'v', 'o')
        if not found[1] then return false end
        redis.call('DEL', KEYS[1])
        redis.call('LREM', found[2], 0, ARGV[1])
        return found[1]
        """;

    // Compared as text, because Lua's numbers are not exact above 2^53. A longer one is higher, since none starts with a zero.
    // A damaged one is left as it is, so that the caller sees it.
    private const string KeepNewest = """
        local found, new = redis.call('HMGET', KEYS[1], 's', 'h'), ARGV[1]
        local saved, hash = found[1], found[2]
        local isNewer
        if saved then
          isNewer = hash and #hash > 0 and saved:match('^%d+$') and (#new > #saved or (#new == #saved and new > saved))
        else
          isNewer = redis.call('EXISTS', KEYS[1]) == 0
        end
        if not isNewer then return found end
        redis.call('HSET', KEYS[1], 's', new, 'h', ARGV[2])
        return {new, ARGV[2]}
        """;

    // In a script, because the client allows INFO itself only on connections with admin rights. The key picks the server in a cluster.
    private const string ReadMemoryInfo = "return redis.call('INFO', 'memory')";

    private readonly IDatabase _database;
    private readonly bool _skipEvictionCheck;
    private readonly TimeProvider _clock;
    private readonly string _entries;
    private readonly string _owners;
    private readonly string _marks;
    private readonly string _lists;
    private long _policyCheckedAt = long.MinValue;

    /// <param name="redis">Use TLS and a password. What is stored includes user IDs, and keys for answers on their way.</param>
    /// <exception cref="ArgumentException">The prefix is not allowed.</exception>
    public RedisTransactionStore(IConnectionMultiplexer redis, RedisStoreOptions? options = null) : this(redis, options, TimeProvider.System) { }

    internal RedisTransactionStore(IConnectionMultiplexer redis, RedisStoreOptions? options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(redis);
        options ??= new();
        if (options.KeyPrefix is null || !AllowedPrefix().IsMatch(options.KeyPrefix)) throw new ArgumentException("The key prefix is not allowed.", nameof(options));
        (_database, _skipEvictionCheck, _clock) = (redis.GetDatabase(), options.SkipEvictionCheck, clock);
        var tag = $"{{{options.KeyPrefix}}}";
        (_entries, _owners, _marks, _lists) = ($"{tag}:e:", $"{tag}:o:", $"{tag}:m:", $"{tag}:t:");
    }

    public async Task<bool> TryAddAsync(byte[] owner, byte[] key, byte[] value, DateTimeOffset expiresAt, int ownerLimit = 5, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(ownerLimit, 1);
        ArgumentNullException.ThrowIfNull(value);
        var id = Convert.ToHexString(key);
        var result = await RunAsync(() => _database.ScriptEvaluateAsync(Add, [_owners + Convert.ToHexString(owner), _entries + id],
            [_entries, id, value, ownerLimit, expiresAt.ToUnixTimeMilliseconds()], CommandFlags.DemandMaster), ct).ConfigureAwait(false);
        return (int)result == 1;
    }

    public Task RemoveOwnerAsync(byte[] owner, CancellationToken ct = default) =>
        RunAsync(() => _database.ScriptEvaluateAsync(RemoveOwner, [_owners + Convert.ToHexString(owner)], [_entries], CommandFlags.DemandMaster), ct);

    public async Task<byte[]?> GetAsync(byte[] key, CancellationToken ct = default) =>
        await RunAsync(() => _database.HashGetAsync(_entries + Convert.ToHexString(key), "v", CommandFlags.DemandMaster), ct).ConfigureAwait(false);

    public async Task<byte[]?> TakeAsync(byte[] key, CancellationToken ct = default)
    {
        var id = Convert.ToHexString(key);
        return (byte[]?)await RunAsync(() => _database.ScriptEvaluateAsync(Take, [_entries + id], [id], CommandFlags.DemandMaster), ct).ConfigureAwait(false);
    }

    public async Task<bool> TryMarkUsedAsync(byte[] key, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        // Rounded up, so that a mark never ends early.
        var expiry = expiresAt.AddTicks(TimeSpan.TicksPerMillisecond - 1).ToUnixTimeMilliseconds();
        var result = await RunAsync(() => _database.ExecuteAsync("SET", [(RedisKey)(_marks + Convert.ToHexString(key)), 1, "NX", "PXAT", expiry], CommandFlags.DemandMaster), ct).ConfigureAwait(false);
        return !result.IsNull;
    }

    /// <inheritdoc/>
    public async Task<SeenTrustList> KeepNewestAsync(string listId, SeenTrustList seen, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(listId);
        ArgumentNullException.ThrowIfNull(seen);
        ArgumentOutOfRangeException.ThrowIfNegative(seen.Sequence);
        if (seen.ClaimsHash is not { Length: > 0 }) throw new ArgumentException("The trust list has no hash.", nameof(seen));
        var saved = (RedisResult[])(await RunAsync(() => _database.ScriptEvaluateAsync(KeepNewest, [_lists + listId],
            [seen.Sequence.ToString(CultureInfo.InvariantCulture), seen.ClaimsHash], CommandFlags.DemandMaster), ct).ConfigureAwait(false))!;
        return long.TryParse((string?)saved[0], NumberStyles.None, CultureInfo.InvariantCulture, out var sequence) && (byte[]?)saved[1] is { Length: > 0 } hash
            ? new SeenTrustList(sequence, hash)
            : throw new InvalidOperationException($"The saved history of a trust list is damaged. Restore the key {_lists}{listId} from a backup if you can. If you delete it, an older list could be accepted.");
    }

    /// <summary>Cancelling stops only the wait: Redis may still do the work.</summary>
    private async Task<T> RunAsync<T>(Func<Task<T>> run, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        await CheckPolicyAsync(ct).ConfigureAwait(false);
        try
        {
            return await run().WaitAsync(ct).ConfigureAwait(false);
        }
        catch (RedisServerException e) when (e.Message.Contains("OOM", StringComparison.Ordinal))
        {
            throw new StoreFullException();
        }
    }

    /// <summary>Asked again now and then, because the setting can change and a failover can move the data to another server.</summary>
    private async Task CheckPolicyAsync(CancellationToken ct)
    {
        if (_skipEvictionCheck) return;
        var now = _clock.GetUtcNow().Ticks;
        if (Volatile.Read(ref _policyCheckedAt) is var checkedAt && checkedAt != long.MinValue && now - checkedAt < PolicyCheckedFor.Ticks) return;

        RedisResult memory;
        try
        {
            memory = await _database.ScriptEvaluateAsync(ReadMemoryInfo, [_marks], flags: CommandFlags.DemandMaster).WaitAsync(ct).ConfigureAwait(false);
        }
        catch (RedisServerException e) when (RefusedCommand().IsMatch(e.Message)) // Not for a short fault, or someone might turn the check off.
        {
            throw new InvalidOperationException("Redis does not let Bareproof read its maxmemory-policy. Allow the INFO command, or check that it is noeviction and set SkipEvictionCheck.", e);
        }
        const string field = "maxmemory_policy:";
        var policy = ((string?)memory)?.Split('\n').FirstOrDefault(line => line.StartsWith(field, StringComparison.Ordinal))?[field.Length..].Trim();
        if (policy != "noeviction")
            throw new InvalidOperationException(policy is null
                ? "Redis does not say what its maxmemory-policy is. Check that it is noeviction, then set SkipEvictionCheck."
                : $"Redis must have maxmemory-policy noeviction, not {policy}. Otherwise used codes could work again.");
        Volatile.Write(ref _policyCheckedAt, now);
    }

    /// <summary>The wordings of Redis 6.2 to 8 and Valkey for a command that is forbidden or renamed.</summary>
    [GeneratedRegex("NOPERM|ACL failure|no permission|can't run this command|unknown.*command", RegexOptions.IgnoreCase)]
    private static partial Regex RefusedCommand();

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{1,64}\z")]
    private static partial Regex AllowedPrefix();
}
