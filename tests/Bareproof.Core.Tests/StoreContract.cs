using Bareproof.Core;
using Xunit;

namespace Bareproof.Core.Tests;

/// <summary>An empty store and the clock it uses.</summary>
/// <param name="AdvanceAsync">Moves the store's clock forward. With a real clock, waits.</param>
public sealed record StoreUnderTest(ITransactionStore Store, Func<DateTimeOffset> Now, Func<TimeSpan, Task> AdvanceAsync);

/// <summary>
/// What every <see cref="ITransactionStore"/> must do. Another package can link this file, which needs nothing else from this
/// project, and derive a class that passes its own factory.
/// </summary>
/// <param name="create">Must return a store with nothing in it, for example one with a new key prefix.</param>
public abstract class StoreContract(Func<Task<StoreUnderTest>> create)
{
    /// <summary>The smallest step of time these tests use. A store on a real clock can choose another.</summary>
    protected virtual TimeSpan Tick => TimeSpan.FromSeconds(1);

    /// <summary>For tests that add and count many times. A store across a network can choose fewer.</summary>
    protected virtual int Rounds => 40;

    private static byte[] B(int value) => BitConverter.GetBytes(value);

    private async Task<(ITransactionStore Store, DateTimeOffset Later, StoreUnderTest Test)> Create()
    {
        var test = await create();
        return (test.Store, test.Now() + 10 * Tick, test);
    }

    [Fact]
    public async Task Get_leaves_the_value_and_take_removes_it()
    {
        var (store, later, _) = await Create();
        Assert.True(await store.TryAddAsync(B(1), B(2), B(3), later));
        Assert.Equal(B(3), await store.GetAsync(B(2)));
        Assert.Equal(B(3), await store.GetAsync(B(2)));
        Assert.Equal(B(3), await store.TakeAsync(B(2)));
        Assert.Null(await store.TakeAsync(B(2)));
        Assert.Null(await store.GetAsync(B(2)));
        Assert.True(await store.TryAddAsync(B(1), B(2), B(4), later)); // The key is free again.
    }

    [Fact]
    public async Task Any_bytes_can_be_stored()
    {
        var (store, later, _) = await Create();
        byte[] all = [.. Enumerable.Range(0, 256).Select(i => (byte)i)];
        Assert.True(await store.TryAddAsync(all, all, all, later));
        Assert.True(await store.TryAddAsync(all, [.. all, 0], [], later)); // An empty value is not a missing one.
        Assert.True(await store.TryAddAsync(all, B(1), new byte[300_000], later));
        Assert.Equal(all, await store.GetAsync(all));
        Assert.Empty((await store.TakeAsync([.. all, 0]))!);
        Assert.Equal(300_000, (await store.TakeAsync(B(1)))!.Length);
    }

    [Fact]
    public async Task Unknown_keys_give_null()
    {
        var (store, later, _) = await Create();
        await store.TryAddAsync(B(1), B(2), B(3), later);
        Assert.Null(await store.GetAsync(B(9)));
        Assert.Null(await store.TakeAsync(B(9)));
        Assert.Null(await store.TakeAsync([]));
        Assert.Null(await store.TakeAsync(B(1))); // An owner is not a key.
    }

    [Fact]
    public async Task An_existing_key_is_not_replaced()
    {
        var (store, later, _) = await Create();
        Assert.True(await store.TryAddAsync(B(1), B(2), B(3), later, 1));
        Assert.False(await store.TryAddAsync(B(1), B(2), B(4), later, 1)); // Not even at the owner's limit.
        Assert.False(await store.TryAddAsync(B(9), B(2), B(4), later, 1));
        Assert.Equal(B(3), await store.TakeAsync(B(2)));
    }

    [Fact]
    public async Task Values_expire_exactly_on_time()
    {
        var (store, later, test) = await Create();
        await store.TryAddAsync(B(1), B(2), B(3), later);
        await store.TryAddAsync(B(1), B(3), B(3), later);
        await test.AdvanceAsync(9 * Tick);
        Assert.NotNull(await store.GetAsync(B(2)));
        Assert.False(await store.TryAddAsync(B(1), B(2), B(4), later + 10 * Tick));
        await test.AdvanceAsync(Tick);
        Assert.Null(await store.GetAsync(B(2)));
        Assert.Null(await store.TakeAsync(B(3)));
        Assert.True(await store.TryAddAsync(B(1), B(2), B(4), later + 10 * Tick)); // The key is free again.
    }

    // A server whose clock is well behind the store's gives times like these.
    [Fact]
    public async Task A_value_that_has_already_expired_is_accepted_and_never_seen()
    {
        var (store, later, test) = await Create();
        var i = 0;
        foreach (var past in new[] { test.Now() - Tick, test.Now(), DateTimeOffset.UnixEpoch, DateTimeOffset.MinValue })
        {
            var key = B(++i);
            Assert.True(await store.TryAddAsync(B(1), key, B(3), past));
            Assert.Null(await store.GetAsync(key));
            Assert.Null(await store.TakeAsync(key));
            Assert.True(await store.TryAddAsync(B(1), key, B(4), later)); // The key is free.
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task An_expired_value_leaves_the_owners_others_removable(int live)
    {
        var (store, later, test) = await Create();
        for (var i = 1; i <= live; i++) await store.TryAddAsync(B(1), B(i), B(i), later);
        Assert.True(await store.TryAddAsync(B(1), B(9), B(9), test.Now() - Tick));
        for (var i = 1; i <= live; i++) Assert.NotNull(await store.GetAsync(B(i)));

        await store.RemoveOwnerAsync(B(1));
        for (var i = 1; i <= live; i++) Assert.Null(await store.GetAsync(B(i)));
    }

    [Fact]
    public async Task An_expired_first_value_does_not_hide_later_ones()
    {
        var (store, later, test) = await Create();
        await store.TryAddAsync(B(1), B(9), B(9), test.Now() - Tick);
        await store.TryAddAsync(B(1), B(2), B(2), later);
        await store.TryAddAsync(B(1), B(8), B(8), test.Now() - Tick);
        await store.RemoveOwnerAsync(B(1));
        Assert.Null(await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task An_expired_value_at_the_owner_limit_drops_the_oldest_and_takes_no_place()
    {
        var (store, later, test) = await Create();
        for (var i = 1; i <= 3; i++) await store.TryAddAsync(B(1), B(i), B(i), later, 3);
        Assert.True(await store.TryAddAsync(B(1), B(9), B(9), test.Now() - Tick, 3));
        Assert.Null(await store.GetAsync(B(1)));
        Assert.NotNull(await store.GetAsync(B(2)));

        await store.TryAddAsync(B(1), B(4), B(4), later, 3);
        for (var i = 2; i <= 4; i++) Assert.NotNull(await store.GetAsync(B(i)));
        await store.RemoveOwnerAsync(B(1));
        for (var i = 2; i <= 4; i++) Assert.Null(await store.GetAsync(B(i)));
    }

    [Fact]
    public async Task An_expired_value_does_not_replace_a_live_one()
    {
        var (store, later, test) = await Create();
        await store.TryAddAsync(B(1), B(2), B(3), later);
        Assert.False(await store.TryAddAsync(B(1), B(2), B(4), test.Now() - Tick, 1));
        Assert.False(await store.TryAddAsync(B(9), B(2), B(4), test.Now() - Tick));
        Assert.Equal(B(3), await store.GetAsync(B(2)));
        await store.RemoveOwnerAsync(B(1));
        Assert.Null(await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task A_shorter_lived_value_leaves_the_owners_others_removable()
    {
        var (store, later, test) = await Create();
        await store.TryAddAsync(B(1), B(1), B(1), later);
        await store.TryAddAsync(B(1), B(2), B(2), test.Now() + 2 * Tick);
        await test.AdvanceAsync(3 * Tick);
        Assert.NotNull(await store.GetAsync(B(1)));
        await store.RemoveOwnerAsync(B(1));
        Assert.Null(await store.GetAsync(B(1)));
    }

    [Fact]
    public async Task Marks_last_exactly_until_they_expire()
    {
        var (store, later, test) = await Create();
        Assert.True(await store.TryMarkUsedAsync(B(1), later));
        Assert.False(await store.TryMarkUsedAsync(B(1), later));
        await test.AdvanceAsync(9 * Tick);
        Assert.False(await store.TryMarkUsedAsync(B(1), later + 100 * Tick)); // Trying again does not extend it either.
        await test.AdvanceAsync(Tick);
        Assert.True(await store.TryMarkUsedAsync(B(1), later + 100 * Tick));
    }

    [Fact]
    public async Task Owners_lose_only_their_own_oldest()
    {
        var (store, later, _) = await Create();
        await store.TryAddAsync(B(99), B(0), B(0), later, 3);
        // The oldest is the first added, not the first to expire.
        for (var i = 1; i <= 3; i++) await store.TryAddAsync(B(1), B(i), B(i), later - i * Tick, 3);
        for (var i = 0; i <= 3; i++) Assert.NotNull(await store.GetAsync(B(i)));

        await store.TryAddAsync(B(1), B(4), B(4), later, 3);
        Assert.Null(await store.GetAsync(B(1)));
        foreach (var i in new[] { 0, 2, 3, 4 }) Assert.NotNull(await store.GetAsync(B(i)));
    }

    [Fact]
    public async Task The_owner_limit_is_5_unless_given()
    {
        var (store, later, _) = await Create();
        for (var i = 1; i <= 5; i++) await store.TryAddAsync(B(1), B(i), B(i), later);
        Assert.NotNull(await store.GetAsync(B(1)));
        await store.TryAddAsync(B(1), B(6), B(6), later);
        Assert.Null(await store.GetAsync(B(1)));
        Assert.NotNull(await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task Each_call_applies_its_own_limit()
    {
        var (store, later, _) = await Create();
        for (var i = 1; i <= 8; i++) await store.TryAddAsync(B(1), B(i), B(i), later, 8);
        for (var i = 1; i <= 8; i++) Assert.NotNull(await store.GetAsync(B(i)));

        await store.TryAddAsync(B(1), B(9), B(9), later, 3); // Leaves three in all.
        for (var i = 1; i <= 6; i++) Assert.Null(await store.GetAsync(B(i)));
        for (var i = 7; i <= 9; i++) Assert.NotNull(await store.GetAsync(B(i)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task The_owner_limit_must_be_positive(int limit)
    {
        var (store, later, _) = await Create();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await store.TryAddAsync(B(1), B(2), B(3), later, limit));
        Assert.Null(await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task Taken_and_expired_values_do_not_count_against_the_owner()
    {
        var (store, later, test) = await Create();
        await store.TryAddAsync(B(1), B(1), B(1), later, 2);
        await store.TryAddAsync(B(1), B(2), B(2), test.Now() + 2 * Tick, 2);
        await store.TakeAsync(B(1));
        await store.TryAddAsync(B(1), B(3), B(3), later, 2);
        Assert.NotNull(await store.GetAsync(B(2)));
        await test.AdvanceAsync(2 * Tick);
        await store.TryAddAsync(B(1), B(4), B(4), later, 2);
        Assert.NotNull(await store.GetAsync(B(3)));
    }

    [Fact]
    public async Task Removing_an_owner_removes_all_their_values_and_nothing_else()
    {
        var (store, later, _) = await Create();
        await store.TryAddAsync(B(1), B(1), B(1), later);
        await store.TryAddAsync(B(1), B(2), B(2), later);
        await store.TryAddAsync(B(2), B(3), B(3), later);
        Assert.True(await store.TryMarkUsedAsync(B(1), later)); // The same bytes as the owner and one of their keys.
        Assert.True(await store.TryMarkUsedAsync(B(4), later));

        await store.RemoveOwnerAsync(B(1));
        Assert.Null(await store.GetAsync(B(1)));
        Assert.Null(await store.TakeAsync(B(2)));
        Assert.Equal(B(3), await store.GetAsync(B(3)));
        Assert.False(await store.TryMarkUsedAsync(B(1), later));
        Assert.False(await store.TryMarkUsedAsync(B(4), later));
    }

    [Fact]
    public async Task A_removed_owner_starts_again_from_nothing()
    {
        var (store, later, _) = await Create();
        await store.RemoveOwnerAsync(B(1)); // Nobody yet. Not an error.
        for (var i = 1; i <= 2; i++) await store.TryAddAsync(B(1), B(i), B(i), later, 2);
        await store.RemoveOwnerAsync(B(1));
        await store.RemoveOwnerAsync(B(1));

        for (var i = 1; i <= 2; i++) Assert.True(await store.TryAddAsync(B(1), B(i), B(i + 10), later, 2));
        for (var i = 1; i <= 2; i++) Assert.Equal(B(i + 10), await store.GetAsync(B(i)));
    }

    [Fact]
    public async Task Values_and_marks_have_separate_keys()
    {
        var (store, later, _) = await Create();
        Assert.True(await store.TryAddAsync(B(1), B(2), B(3), later));
        Assert.True(await store.TryMarkUsedAsync(B(2), later));
        Assert.Equal(B(3), await store.TakeAsync(B(2)));
        Assert.False(await store.TryMarkUsedAsync(B(2), later));
        Assert.Null(await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task Adding_values_never_drops_a_mark()
    {
        var (store, later, _) = await Create();
        for (var i = 0; i < Rounds; i++) Assert.True(await store.TryMarkUsedAsync(B(i), later));
        for (var i = 0; i < 5 * Rounds; i++) await store.TryAddAsync(B(7), B(i), B(i), later, 1);
        for (var i = 0; i < Rounds; i++) Assert.False(await store.TryMarkUsedAsync(B(i), later));
    }

    [Fact]
    public async Task Callers_cannot_change_a_stored_value()
    {
        var (store, later, _) = await Create();
        var value = B(3);
        await store.TryAddAsync(B(1), B(2), value, later);
        value[0] = 99;
        (await store.GetAsync(B(2)))![0] = 99;
        Assert.Equal(B(3), await store.GetAsync(B(2)));
    }

    [Fact]
    public async Task Parallel_callers_have_exactly_one_winner()
    {
        for (var round = 0; round < Rounds; round++)
        {
            var (store, later, _) = await Create();
            await store.TryAddAsync(B(1), B(2), B(3), later);
            Assert.Equal(1, await CountWinners(16, async _ => await store.TakeAsync(B(2)) is not null));
            Assert.Equal(1, await CountWinners(16, _ => store.TryMarkUsedAsync(B(2), later)));
            Assert.Equal(1, await CountWinners(16, i => store.TryAddAsync(B(i), B(5), B(i), later)));
        }
    }

    [Fact]
    public async Task Parallel_callers_cannot_exceed_the_owner_limit()
    {
        for (var round = 0; round < Rounds; round++)
        {
            var (store, later, _) = await Create();
            Assert.Equal(16, await CountWinners(16, i => store.TryAddAsync(B(1), B(i), B(i), later, 3)));
            var left = 0;
            for (var i = 0; i < 16; i++) left += await store.GetAsync(B(i)) is null ? 0 : 1;
            Assert.Equal(3, left);
        }
    }

    /// <summary>Starts all callers at the same moment, on their own threads.</summary>
    protected static async Task<int> CountWinners(int callers, Func<int, Task<bool>> attempt)
    {
        using var start = new Barrier(callers);
        var results = await Task.WhenAll(Enumerable.Range(0, callers).Select(i => Task.Factory.StartNew(() =>
        {
            start.SignalAndWait();
            return attempt(i).Result;
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)));
        return results.Count(won => won);
    }
}
