using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

/// <summary>The shared tests, then what only this store has: a capacity.</summary>
public class StoreTests() : StoreContract(Create)
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly DateTimeOffset Later = Now.AddMinutes(5);
    private readonly TestClock _clock = new(Now);

    private static Task<StoreUnderTest> Create()
    {
        var clock = new TestClock(Now);
        return Task.FromResult(new StoreUnderTest(new InMemoryTransactionStore(clock, capacity: 1000), () => clock.Now, time =>
        {
            clock.Now += time;
            return Task.CompletedTask;
        }));
    }

    private static byte[] B(int value) => BitConverter.GetBytes(value);
    private InMemoryTransactionStore Store(int capacity) => new(_clock, capacity);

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
        var store = Store(capacity: 2);
        await store.TryAddAsync(B(1), B(1), B(1), Later);
        await store.TryMarkUsedAsync(B(2), Later);
        Assert.True(await store.TryAddAsync(B(1), B(3), B(3), Later, 1));
        Assert.Null(await store.GetAsync(B(1)));
        Assert.False(await store.TryMarkUsedAsync(B(2), Later));
    }

    [Fact]
    public async Task Removing_an_owner_makes_room()
    {
        var store = Store(capacity: 3);
        for (var i = 1; i <= 3; i++) await store.TryAddAsync(B(1), B(i), B(i), Later);
        await Assert.ThrowsAsync<StoreFullException>(() => store.TryAddAsync(B(2), B(4), B(4), Later));
        await store.RemoveOwnerAsync(B(1));
        for (var i = 1; i <= 3; i++) Assert.True(await store.TryAddAsync(B(2), B(i), B(i), Later));
    }

    /// <summary>The class repeats the interface's default, which callers of the class see instead.</summary>
    [Fact]
    public async Task The_owner_limit_is_also_5_when_the_class_is_used_directly()
    {
        var store = Store(capacity: 100);
        for (var i = 1; i <= 6; i++) await store.TryAddAsync(B(1), B(i), B(i), Later);
        Assert.Null(await store.GetAsync(B(1)));
        Assert.NotNull(await store.GetAsync(B(2)));
    }

    [Fact]
    public void The_capacity_must_be_positive() => Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryTransactionStore(capacity: 0));

    [Fact]
    public async Task Works_with_the_real_clock()
    {
        var store = new InMemoryTransactionStore();
        await store.TryAddAsync(B(1), B(2), B(3), DateTimeOffset.UtcNow.AddMinutes(1));
        await store.TryAddAsync(B(1), B(3), B(3), DateTimeOffset.UtcNow.AddMinutes(-1));
        Assert.NotNull(await store.TakeAsync(B(2)));
        Assert.Null(await store.TakeAsync(B(3)));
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
