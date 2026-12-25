using Bareproof.Core.Trust;
using Xunit;

namespace Bareproof.Core.Tests;

/// <summary>
/// What every <see cref="ITrustListHistory"/> must do. Another package can link this file, which needs nothing else from this
/// project, and derive a class that passes its own factory.
/// </summary>
/// <param name="create">Must return one with nothing in it.</param>
public abstract class TrustListHistoryContract(Func<Task<ITrustListHistory>> create)
{
    private static SeenTrustList Seen(long sequence, byte hash = 1) => new(sequence, [.. Enumerable.Repeat(hash, 32)]);

    private static async Task AssertKept(SeenTrustList expected, Task<SeenTrustList> actual)
    {
        var kept = await actual;
        Assert.Equal((expected.Sequence, Convert.ToHexString(expected.ClaimsHash)), (kept.Sequence, Convert.ToHexString(kept.ClaimsHash)));
    }

    [Fact]
    public async Task The_newest_is_kept_and_an_older_one_changes_nothing()
    {
        var history = await create();
        await AssertKept(Seen(0, 0), history.KeepNewestAsync("a", Seen(0, 0)));
        await AssertKept(Seen(5, 5), history.KeepNewestAsync("a", Seen(5, 5)));
        await AssertKept(Seen(5, 5), history.KeepNewestAsync("a", Seen(4, 4)));
        await AssertKept(Seen(5, 5), history.KeepNewestAsync("a", Seen(5, 5)));
        await AssertKept(Seen(6, 6), history.KeepNewestAsync("a", Seen(6, 6)));
    }

    [Fact]
    public async Task The_first_with_a_sequence_stays()
    {
        var history = await create();
        await history.KeepNewestAsync("a", Seen(5, 1));
        await AssertKept(Seen(5, 1), history.KeepNewestAsync("a", Seen(5, 2)));
        await AssertKept(Seen(5, 1), history.KeepNewestAsync("a", Seen(5, 1)));
    }

    /// <summary>As text, 9 comes after 10. As floating point, the last three are the same.</summary>
    [Fact]
    public async Task Sequences_are_compared_as_exact_whole_numbers()
    {
        long[] rising = [0, 9, 10, 99, 100, 9_007_199_254_740_992, 9_007_199_254_740_993, long.MaxValue - 2, long.MaxValue - 1, long.MaxValue];
        var history = await create();
        for (var i = 0; i < rising.Length; i++)
        {
            await AssertKept(Seen(rising[i]), history.KeepNewestAsync("a", Seen(rising[i])));
            if (i > 0) await AssertKept(Seen(rising[i]), history.KeepNewestAsync("a", Seen(rising[i - 1])));
        }
    }

    [Fact]
    public async Task Each_list_has_its_own()
    {
        var history = await create();
        await history.KeepNewestAsync("a", Seen(5));
        await AssertKept(Seen(1, 9), history.KeepNewestAsync("b", Seen(1, 9)));
        await AssertKept(Seen(5), history.KeepNewestAsync("a", Seen(0)));
    }

    [Fact]
    public async Task Many_at_once_never_lower_it()
    {
        var history = await create();
        for (var round = 0; round < 10; round++)
        {
            var id = $"list{round}";
            var order = Enumerable.Range(1, 50).ToArray();
            new Random(round).Shuffle(order);
            var kept = await Task.WhenAll(order.Select(n => Task.Run(async () => (Asked: n, Kept: await history.KeepNewestAsync(id, Seen(n, (byte)n))))));
            Assert.All(kept, k => Assert.True(k.Kept.Sequence >= k.Asked && k.Kept.ClaimsHash[0] == k.Kept.Sequence));
            await AssertKept(Seen(50, 50), history.KeepNewestAsync(id, Seen(0)));
        }
    }
}
