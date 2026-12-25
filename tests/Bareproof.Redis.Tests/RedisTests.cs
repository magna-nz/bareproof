using System.Security.Cryptography;
using Bareproof.Core;
using Bareproof.Core.Tests;
using Bareproof.Core.Trust;
using StackExchange.Redis;

namespace Bareproof.Redis.Tests;

/// <summary>Needs BAREPROOF_REDIS, such as localhost:6379, for a Redis that holds nothing else. Without it these tests are skipped.</summary>
internal static class Server
{
    private static readonly Lazy<Task<ConnectionMultiplexer>> Shared = new(ConnectAsync);

    public static Task<ConnectionMultiplexer> GetAsync()
    {
        Assert.SkipWhen(string.IsNullOrEmpty(Address), "Set BAREPROOF_REDIS to the address of an empty Redis.");
        return Shared.Value;
    }

    /// <summary>As a customer would connect. The store must not need admin rights.</summary>
    public static async Task<ConnectionMultiplexer> ConnectAsync() => await ConnectionMultiplexer.ConnectAsync(Address!);

    private static readonly Lazy<Task<ConnectionMultiplexer>> Admin = new(async () => await ConnectionMultiplexer.ConnectAsync(Address + ",allowAdmin=true"));

    public static async Task<IServer> AdminAsync()
    {
        await GetAsync();
        return (await Admin.Value).GetServers().Single();
    }

    public static async Task<ConnectionMultiplexer> ConnectAsAsync(string user, string password) => await ConnectionMultiplexer.ConnectAsync($"{Address},user={user},password={password}");

    public static string NewPrefix() => "test-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(8));

    private static string? Address => Environment.GetEnvironmentVariable("BAREPROOF_REDIS");
}

public sealed class RedisStoreContract() : StoreContract(async () =>
{
    var redis = await Server.GetAsync();
    var server = redis.GetServers().Single();
    // Redis decides what has expired, so its clock is the one that counts.
    var (redisTime, start) = (new DateTimeOffset(await server.TimeAsync(), TimeSpan.Zero), TimeProvider.System.GetTimestamp());
    DateTimeOffset Now() => redisTime + TimeProvider.System.GetElapsedTime(start);
    var tests = Now();
    return new StoreUnderTest(new RedisTransactionStore(redis, new() { KeyPrefix = Server.NewPrefix() }), () => tests, async step =>
    {
        tests += step;
        // Redis counts in milliseconds, and marks are rounded up so that they never end early.
        while (Now() < tests + TimeSpan.FromMilliseconds(5)) await Task.Delay(5);
    });
})
{
    protected override TimeSpan Tick => TimeSpan.FromSeconds(1); // A pause longer than this fails the test, so not too short for a busy computer.
    protected override int Rounds => 10;
}

public sealed class RedisHistoryContract() : TrustListHistoryContract(async () =>
    new RedisTransactionStore(await Server.GetAsync(), new() { KeyPrefix = Server.NewPrefix() }));

public class RedisTests
{
    private static readonly DateTimeOffset Later = DateTimeOffset.UtcNow.AddMinutes(5);

    private static async Task<(RedisTransactionStore Store, IDatabase Database, string Prefix)> CreateAsync()
    {
        var redis = await Server.GetAsync();
        var prefix = Server.NewPrefix();
        return (new RedisTransactionStore(redis, new() { KeyPrefix = prefix }), redis.GetDatabase(), prefix);
    }

    [Fact]
    public async Task Everything_saved_expires_and_shares_one_slot()
    {
        var (store, database, prefix) = await CreateAsync();
        await store.TryAddAsync([1], [2], [3], Later);
        await store.TryAddAsync([1], [3], [3], Later.AddMinutes(-3)); // The owner's list must outlive the longest.
        await store.TryMarkUsedAsync([4], Later);
        var keys = (await Server.AdminAsync()).Keys(pattern: $"*{prefix}*").Select(k => k.ToString()).Order().ToArray();
        Assert.Equal([$"{{{prefix}}}:e:02", $"{{{prefix}}}:e:03", $"{{{prefix}}}:m:04", $"{{{prefix}}}:o:01"], keys);
        foreach (var key in keys) Assert.InRange((await database.KeyTimeToLiveAsync(key))!.Value, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(6));
        Assert.InRange((await database.KeyTimeToLiveAsync(keys[3]))!.Value, TimeSpan.FromMinutes(4), TimeSpan.FromMinutes(6));

        await store.TakeAsync([2]);
        await store.TakeAsync([3]);
        Assert.False(await database.KeyExistsAsync(keys[3]));
    }

    [Fact]
    public async Task An_expired_value_leaves_nothing_behind_and_keeps_the_owners_list()
    {
        var (store, database, prefix) = await CreateAsync();
        var admin = await Server.AdminAsync();
        string[] Keys() => [.. admin.Keys(pattern: $"*{prefix}*").Select(k => k.ToString()).Order()];
        var past = DateTimeOffset.UtcNow.AddHours(-1);

        await store.TryAddAsync([1], [9], [9], past);
        Assert.Empty(Keys()); // Not even a list with no expiry.

        await store.TryAddAsync([1], [2], [3], Later);
        await store.TryAddAsync([1], [8], [8], past);
        Assert.Equal([$"{{{prefix}}}:e:02", $"{{{prefix}}}:o:01"], Keys());
        Assert.Equal(["02"], (await database.ListRangeAsync($"{{{prefix}}}:o:01")).Select(v => v.ToString()));
        Assert.InRange((await database.KeyTimeToLiveAsync($"{{{prefix}}}:o:01"))!.Value, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(6));
    }

    /// <summary>The first owner's list still names the key, but the value is no longer theirs.</summary>
    [Fact]
    public async Task A_key_that_expired_and_has_a_new_owner_is_safe_from_the_old_one()
    {
        var (store, _, _) = await CreateAsync();
        await store.TryAddAsync([1], [2], [3], DateTimeOffset.UtcNow.AddMilliseconds(200));
        await store.TryAddAsync([1], [9], [9], Later);
        while (await store.GetAsync([2]) is not null) await Task.Delay(20);
        Assert.True(await store.TryAddAsync([7], [2], [4], Later));

        await store.TryAddAsync([1], [8], [8], Later, 1);
        Assert.Equal([4], await store.GetAsync([2]));
        await store.RemoveOwnerAsync([1]);
        Assert.Equal([4], await store.GetAsync([2]));
        Assert.Null(await store.GetAsync([8]));
    }

    [Fact]
    public async Task A_key_added_again_after_expiry_counts_once()
    {
        var (store, _, _) = await CreateAsync();
        await store.TryAddAsync([1], [9], [9], Later, 2);
        await store.TryAddAsync([1], [2], [3], DateTimeOffset.UtcNow.AddMilliseconds(200), 2);
        while (await store.GetAsync([2]) is not null) await Task.Delay(20);
        Assert.True(await store.TryAddAsync([1], [2], [4], Later, 2));
        Assert.NotNull(await store.GetAsync([9]));
        await store.TryAddAsync([1], [5], [5], Later, 2);
        Assert.Null(await store.GetAsync([9]));
        Assert.Equal([4], await store.GetAsync([2]));
    }

    [Fact]
    public async Task Different_prefixes_are_separate()
    {
        var (first, _, _) = await CreateAsync();
        var (second, _, _) = await CreateAsync();
        await first.TryAddAsync([1], [2], [3], Later);
        Assert.Null(await second.GetAsync([2]));
        Assert.True(await first.TryMarkUsedAsync([2], Later));
        Assert.True(await second.TryMarkUsedAsync([2], Later));
    }

    [Fact]
    public async Task Two_servers_share_what_is_used()
    {
        var (first, _, prefix) = await CreateAsync();
        await using var other = await Server.ConnectAsync();
        var second = new RedisTransactionStore(other, new() { KeyPrefix = prefix });
        for (byte i = 0; i < 50; i++)
        {
            await first.TryAddAsync([1], [i], [i], Later, 100);
            var taken = await Task.WhenAll(first.TakeAsync([i]), second.TakeAsync([i]));
            Assert.Single(taken, v => v is not null);
            Assert.Single(await Task.WhenAll(first.TryMarkUsedAsync([i], Later), second.TryMarkUsedAsync([i], Later)), won => won);
        }
    }

    [Fact]
    public async Task The_history_of_a_trust_list_has_no_end_and_survives_a_new_server()
    {
        var (store, database, prefix) = await CreateAsync();
        await store.KeepNewestAsync("A1", new(5, [5]));
        Assert.Null(await database.KeyTimeToLiveAsync($"{{{prefix}}}:t:A1"));
        await using var other = await Server.ConnectAsync();
        var kept = await new RedisTransactionStore(other, new() { KeyPrefix = prefix }).KeepNewestAsync("A1", new(4, [4]));
        Assert.Equal(5, kept.Sequence);
        Assert.Equal([5], kept.ClaimsHash);
    }

    [Fact]
    public async Task A_trust_list_without_a_hash_is_refused_before_it_is_saved()
    {
        var (store, database, prefix) = await CreateAsync();
        await Assert.ThrowsAsync<ArgumentException>(() => store.KeepNewestAsync("A1", new(5, [])));
        Assert.False(await database.KeyExistsAsync($"{{{prefix}}}:t:A1"));
        Assert.Equal(4, (await store.KeepNewestAsync("A1", new(4, [4]))).Sequence);
    }

    [Theory]
    [InlineData("s", "x")]
    [InlineData("s", null)]
    [InlineData("s", "")]
    [InlineData("s", "!")] // Comes before every digit.
    [InlineData("s", "99999999999999999999")]
    [InlineData("h", "")]
    [InlineData("h", null)]
    public async Task A_damaged_history_is_an_error_and_not_an_answer(string field, string? value)
    {
        var (store, database, prefix) = await CreateAsync();
        await store.KeepNewestAsync("A1", new(5, [5]));
        if (value is null) await database.HashDeleteAsync($"{{{prefix}}}:t:A1", field);
        else await database.HashSetAsync($"{{{prefix}}}:t:A1", field, value);
        foreach (var sequence in new[] { 4, 5, 6 }) // A newer list must not hide it either.
            Assert.Contains($"{{{prefix}}}:t:A1", (await Assert.ThrowsAsync<InvalidOperationException>(() => store.KeepNewestAsync("A1", new(sequence, [5])))).Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a}b")]
    [InlineData("a\n")]
    [InlineData(null)]
    public async Task Bad_prefixes_are_refused(string? prefix)
    {
        var redis = await Server.GetAsync();
        Assert.Throws<ArgumentException>(() => new RedisTransactionStore(redis, new() { KeyPrefix = prefix! }));
        Assert.Throws<ArgumentException>(() => new RedisTransactionStore(redis, new() { KeyPrefix = new string('a', 65) }));
        Assert.Throws<ArgumentNullException>(() => new RedisTransactionStore(null!));
    }

    [Fact]
    public async Task A_cancelled_call_does_nothing()
    {
        var (store, _, _) = await CreateAsync();
        await store.TryAddAsync([1], [2], [3], Later);
        var gone = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.TakeAsync([2], gone));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.TryMarkUsedAsync([2], Later, gone));
        Assert.True(await store.TryMarkUsedAsync([2], Later));
        Assert.NotNull(await store.TakeAsync([2]));
    }

    // One test, because these change the server for everyone. Tests in this project
    // run one at a time.
    [Fact]
    public async Task It_refuses_to_run_where_marks_could_be_dropped_and_says_when_it_is_full()
    {
        var admin = await Server.AdminAsync();
        var clock = new Clock();
        var redis = await Server.GetAsync();
        var store = new RedisTransactionStore(redis, new() { KeyPrefix = Server.NewPrefix() }, clock);
        try
        {
            Assert.True(await store.TryMarkUsedAsync([1], Later));
            await admin.ConfigSetAsync("maxmemory-policy", "allkeys-lru");
            Assert.False(await store.TryMarkUsedAsync([1], Later)); // Checked a moment ago.
            clock.Now += TimeSpan.FromMinutes(5);
            foreach (var call in new Func<Task>[] { () => store.TryMarkUsedAsync([2], Later), () => store.GetAsync([2]), () => store.TakeAsync([2]), () => store.RemoveOwnerAsync([2]), () => store.TryAddAsync([1], [2], [3], Later), () => store.KeepNewestAsync("A1", new(1, [1])) })
                Assert.Contains("noeviction, not allkeys-lru", (await Assert.ThrowsAsync<InvalidOperationException>(call)).Message);
            var trusting = new RedisTransactionStore(redis, new() { KeyPrefix = Server.NewPrefix(), SkipEvictionCheck = true });
            Assert.True(await trusting.TryMarkUsedAsync([2], Later));

            await admin.ConfigSetAsync("maxmemory-policy", "noeviction");
            Assert.True(await store.TryAddAsync([1], [2], [3], Later));
            await store.KeepNewestAsync("A1", new(1, [1]));
            await admin.ConfigSetAsync("maxmemory", "1");
            await Assert.ThrowsAsync<StoreFullException>(() => store.KeepNewestAsync("A1", new(2, [2])));
            Assert.Equal(1, (await store.KeepNewestAsync("A1", new(1, [1]))).Sequence); // The list in use still works.
            await Assert.ThrowsAsync<StoreFullException>(() => store.TryAddAsync([1], [5], [3], Later));
            await Assert.ThrowsAsync<StoreFullException>(() => store.TryMarkUsedAsync([5], Later));
            Assert.False(await store.TryAddAsync([1], [2], [3], Later)); // Still there.
            Assert.Equal([3], await store.TakeAsync([2])); // What is there can still be used up.
            await store.RemoveOwnerAsync([1]);
        }
        finally
        {
            await admin.ConfigSetAsync("maxmemory", "0");
            await admin.ConfigSetAsync("maxmemory-policy", "noeviction");
        }
        Assert.False(await store.TryMarkUsedAsync([1], Later)); // The mark is still there.
    }

    [Fact]
    public async Task It_works_without_admin_rights_and_says_what_is_missing_without_INFO()
    {
        var admin = await Server.AdminAsync();
        try
        {
            await admin.ExecuteAsync("ACL", "SETUSER", "bareproof-test", "on", ">test", "~*", "&*", "+@all", "-@admin");
            await using (var plain = await Server.ConnectAsAsync("bareproof-test", "test"))
                Assert.True(await new RedisTransactionStore(plain, new() { KeyPrefix = Server.NewPrefix() }).TryMarkUsedAsync([1], Later));

            await admin.ExecuteAsync("ACL", "SETUSER", "bareproof-test", "-info");
            await using var limited = await Server.ConnectAsAsync("bareproof-test", "test");
            var store = new RedisTransactionStore(limited, new() { KeyPrefix = Server.NewPrefix() });
            Assert.Contains("Allow the INFO command", (await Assert.ThrowsAsync<InvalidOperationException>(() => store.TryMarkUsedAsync([1], Later))).Message);
        }
        finally
        {
            await admin.ExecuteAsync("ACL", "DELUSER", "bareproof-test");
        }
    }

    [Fact]
    public async Task A_busy_Redis_is_not_mistaken_for_a_missing_permission()
    {
        var admin = await Server.AdminAsync();
        await using var other = await Server.ConnectAsync();
        var (store, _, _) = await CreateAsync();
        await admin.ConfigSetAsync("lua-time-limit", "1");
        try
        {
            var endless = other.GetDatabase().ScriptEvaluateAsync("while true do end");
            await Task.Delay(200);
            Assert.StartsWith("BUSY", (await Assert.ThrowsAsync<RedisServerException>(() => store.TryMarkUsedAsync([1], Later))).Message);
            await admin.ExecuteAsync("SCRIPT", "KILL");
            await Assert.ThrowsAnyAsync<RedisException>(() => endless);
        }
        finally
        {
            await admin.ConfigSetAsync("lua-time-limit", "5000");
        }
        Assert.True(await store.TryMarkUsedAsync([1], Later));
    }

    [Fact]
    public async Task A_lost_connection_is_an_error_and_not_an_answer()
    {
        await Server.GetAsync();
        await using var lost = await Server.ConnectAsync();
        var store = new RedisTransactionStore(lost, new() { KeyPrefix = Server.NewPrefix() });
        await store.TryAddAsync([1], [2], [3], Later);
        await lost.CloseAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => store.TakeAsync([2]));
        await Assert.ThrowsAnyAsync<Exception>(() => store.TryMarkUsedAsync([2], Later));
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
