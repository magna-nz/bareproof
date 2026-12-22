using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class StoreTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly DateTimeOffset Later = Now.AddMinutes(5);
    private readonly TestClock _clock = new(Now);

    private static byte[] B(int value) => BitConverter.GetBytes(value);
    private InMemoryTransactionStore Store(int capacity = 100, int maxPerOwner = 5) => new(_clock, capacity, maxPerOwner);

    [Fact]
    public async Task Get_leaves_the_value_and_take_removes_it()
    {
        var store = Store();
        Assert.True(await store.TryAddAsync(B(1), B(2), B(3), Later));
        Assert.Equal(B(3), await store.GetAsync(B(2)));
        Assert.Equal(B(3), await store.GetAsync(B(2)));
        Assert.Equal(B(3), await store.TakeAsync(B(2)));
        Assert.Null(await store.TakeAsync(B(2)));
        Assert.Null(await store.GetAsync(B(2)));
        Assert.True(await store.TryAddAsync(B(1), B(2), B(4), Later)); // The key is free again.
    }

    [Fact]
    public async Task Unknown_keys_give_null()
    {
        var store = Store();
        await store.TryAddAsync(B(1), B(2), B(3), Later);
        Assert.Null(await store.GetAsync(B(9)));
        Assert.Null(await store.TakeAsync(B(9)));
        Assert.Null(await store.TakeAsync([]));
        Assert.Null(await store.TakeAsync(B(1))); // An owner is not a key.
    }

    [Fact]
    public async Task An_existing_key_is_not_replaced()
    {
        var store = Store(maxPerOwner: 1);
        Assert.True(await store.TryAddAsync(B(1), B(2), B(3), Later));
        Assert.False(await store.TryAddAsync(B(1), B(2), B(4), Later)); // Not even at the owner's limit.
        Assert.False(await store.TryAddAsync(B(9), B(2), B(4), Later));
        Assert.Equal(B(3), await store.TakeAsync(B(2)));
    }

    [Fact]
    public async Task Values_expire_exactly_on_time()
    {
        var store = Store();
        await store.TryAddAsync(B(1), B(2), B(3), Later);
        _clock.Now = Later - Second;
        Assert.NotNull(await store.GetAsync(B(2)));
        Assert.False(await store.TryAddAsync(B(1), B(2), B(4), Later + Second));
        _clock.Now = Later;
        Assert.Null(await store.GetAsync(B(2)));
        Assert.True(await store.TryAddAsync(B(1), B(2), B(4), Later + Second)); // The key is free again.

        var other = Store();
        _clock.Now = Now;
        await other.TryAddAsync(B(1), B(2), B(3), Later);
        _clock.Now = Later;
        Assert.Null(await other.TakeAsync(B(2)));
    }

    [Fact]
    public async Task Marks_last_exactly_until_they_expire()
    {
        var store = Store();
        Assert.True(await store.TryMarkUsedAsync(B(1), Later));
        Assert.False(await store.TryMarkUsedAsync(B(1), Later));
        _clock.Now = Later - Second;
        Assert.False(await store.TryMarkUsedAsync(B(1), Later.AddDays(1))); // Trying again does not extend it either.
        _clock.Now = Later;
        Assert.True(await store.TryMarkUsedAsync(B(1), Later.AddDays(1)));
    }

    [Fact]
    public async Task Owners_lose_only_their_own_oldest()
    {
        var store = Store(maxPerOwner: 3);
        await store.TryAddAsync(B(99), B(0), B(0), Later);
        // The oldest is the first added, not the first to expire.
        for (var i = 1; i <= 3; i++) await store.TryAddAsync(B(1), B(i), B(i), Later - i * Second);
        for (var i = 0; i <= 3; i++) Assert.NotNull(await store.GetAsync(B(i)));

        await store.TryAddAsync(B(1), B(4), B(4), Later);
        Assert.Null(await store.GetAsync(B(1)));
        foreach (var i in new[] { 0, 2, 3, 4 }) Assert.NotNull(await store.GetAsync(B(i)));
    }

    [Fact]
    public async Task Taken_and_expired_values_do_not_count_against_the_owner()
    {
        var store = Store(maxPerOwner: 2);
        await store.TryAddAsync(B(1), B(1), B(1), Later);
        await store.TryAddAsync(B(1), B(2), B(2), Now + Second);
        await store.TakeAsync(B(1));
        await store.TryAddAsync(B(1), B(3), B(3), Later);
        Assert.NotNull(await store.GetAsync(B(2)));
        _clock.Now += Second;
        await store.TryAddAsync(B(1), B(4), B(4), Later);
        Assert.NotNull(await store.GetAsync(B(3)));
    }

    [Fact]
    public async Task A_full_store_refuses_and_drops_nothing()
    {
        var store = Store(capacity: 3);
        await store.TryAddAsync(B(1), B(1), B(1), Later);
        await store.TryMarkUsedAsync(B(2), Later);
        await store.TryMarkUsedAsync(B(3), Later);

        await Assert.ThrowsAsync<StoreFullException>(() => store.TryAddAsync(B(9), B(4), B(4), Later));
        await Assert.ThrowsAsync<StoreFullException>(() => store.TryMarkUsedAsync(B(4), Later));
        Assert.False(await store.TryMarkUsedAsync(B(2), Later)); // A repeat is still recognised.
        Assert.False(await store.TryMarkUsedAsync(B(3), Later));
        Assert.NotNull(await store.TakeAsync(B(1)));

        Assert.True(await store.TryMarkUsedAsync(B(4), Later)); // Taking made room.
        await Assert.ThrowsAsync<StoreFullException>(() => store.TryMarkUsedAsync(B(5), Later));
        _clock.Now = Later;
        Assert.True(await store.TryMarkUsedAsync(B(5), Later + Second)); // So does time.
    }

    [Fact]
    public async Task An_owner_at_their_limit_can_replace_their_own_in_a_full_store()
    {
        var store = Store(capacity: 2, maxPerOwner: 1);
        await store.TryAddAsync(B(1), B(1), B(1), Later);
        await store.TryMarkUsedAsync(B(2), Later);
        Assert.True(await store.TryAddAsync(B(1), B(3), B(3), Later));
        Assert.Null(await store.GetAsync(B(1)));
        Assert.False(await store.TryMarkUsedAsync(B(2), Later));
    }

    [Fact]
    public async Task Adding_values_never_drops_a_mark()
    {
        var store = Store(capacity: 1000, maxPerOwner: 1);
        for (var i = 0; i < 100; i++) Assert.True(await store.TryMarkUsedAsync(B(i), Later));
        for (var i = 0; i < 2000; i++) await store.TryAddAsync(B(7), B(i), B(i), Now + Second);
        for (var i = 0; i < 100; i++) Assert.False(await store.TryMarkUsedAsync(B(i), Later));
    }

    [Fact]
    public async Task Values_and_marks_have_separate_keys()
    {
        var store = Store();
        Assert.True(await store.TryAddAsync(B(1), B(2), B(3), Later));
        Assert.True(await store.TryMarkUsedAsync(B(2), Later));
        Assert.Equal(B(3), await store.TakeAsync(B(2)));
        Assert.False(await store.TryMarkUsedAsync(B(2), Later));
        Assert.Null(await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task Callers_cannot_change_a_stored_value()
    {
        var store = Store();
        var value = B(3);
        await store.TryAddAsync(B(1), B(2), value, Later);
        value[0] = 99;
        (await store.GetAsync(B(2)))![0] = 99;
        Assert.Equal(B(3), await store.GetAsync(B(2)));
    }

    [Fact]
    public void Limits_must_be_positive()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryTransactionStore(capacity: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryTransactionStore(maxPerOwner: 0));
    }

    [Fact]
    public async Task Works_with_the_real_clock()
    {
        var store = new InMemoryTransactionStore();
        await store.TryAddAsync(B(1), B(2), B(3), DateTimeOffset.UtcNow.AddMinutes(1));
        await store.TryAddAsync(B(1), B(3), B(3), DateTimeOffset.UtcNow.AddMinutes(-1));
        Assert.NotNull(await store.TakeAsync(B(2)));
        Assert.Null(await store.TakeAsync(B(3)));
    }

    /// <summary>Starts all callers at the same moment, on their own threads.</summary>
    private static async Task<int> CountWinners(int callers, Func<int, Task<bool>> attempt)
    {
        using var start = new Barrier(callers);
        var results = await Task.WhenAll(Enumerable.Range(0, callers).Select(i => Task.Factory.StartNew(() =>
        {
            start.SignalAndWait();
            return attempt(i).Result;
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));
        return results.Count(won => won);
    }

    [Fact]
    public async Task Parallel_callers_have_exactly_one_winner()
    {
        for (var round = 0; round < 40; round++)
        {
            var store = Store();
            await store.TryAddAsync(B(1), B(2), B(3), Later);
            Assert.Equal(1, await CountWinners(16, async _ => await store.TakeAsync(B(2)) is not null));
            Assert.Equal(1, await CountWinners(16, _ => store.TryMarkUsedAsync(B(2), Later)));
            Assert.Equal(1, await CountWinners(16, i => store.TryAddAsync(B(i), B(5), B(i), Later)));
        }
    }

    [Fact]
    public async Task Parallel_callers_cannot_exceed_the_capacity()
    {
        for (var round = 0; round < 20; round++)
        {
            var store = Store(capacity: 10);
            Assert.Equal(10, await CountWinners(32, async i =>
            {
                try { return i % 2 == 0 ? await store.TryAddAsync(B(i), B(i), B(i), Later) : await store.TryMarkUsedAsync(B(i), Later); }
                catch (StoreFullException) { return false; }
            }));
        }
    }
}
