using Bareproof.Core.Keys;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

/// <summary>A secret store whose answers the test controls.</summary>
internal sealed class FakeSecrets : ISecretSource
{
    private int _calls;
    public int Calls => _calls;
    public Func<string, CancellationToken, Task<IReadOnlyList<byte[]>>> Answer { get; set; } = (_, _) => Task.FromResult<IReadOnlyList<byte[]>>([Seed(1)]);
    public void Give(params byte[][] versions) => Answer = (_, _) => Task.FromResult<IReadOnlyList<byte[]>>(versions);
    public void Fail(Exception? error = null) => Answer = (_, _) => Task.FromException<IReadOnlyList<byte[]>>(error ?? new SecretUnavailableException("Offline."));

    public async ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default)
    {
        Interlocked.Increment(ref _calls);
        return await Answer(name, ct);
    }
}

internal static class Eventually
{
    /// <summary>For work that runs in the background, on real threads.</summary>
    public static async Task Is(Func<ValueTask<bool>> condition)
    {
        for (var i = 0; i < 2000; i++)
        {
            if (await condition()) return;
            await Task.Delay(5);
        }
        Assert.Fail("It did not happen within 10 seconds.");
    }
}

public class SecretSourceTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);
    private readonly TestClock _clock = new(Now);
    private readonly FakeSecrets _inner = new();
    private readonly CachedSecretSource _cache;

    public SecretSourceTests() => _cache = new CachedSecretSource(_inner, clock: _clock);

    private async Task<byte> First(string name = "a") => (await _cache.GetAsync(name))[0][0];

    /// <summary>Calls that hang for ever, even after the store works again, must not stop new ones for ever.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_store_that_left_ten_calls_hanging_is_tried_every_15_minutes(bool wasRemoved)
    {
        if (wasRemoved)
        {
            await First();
            _clock.Now += 5 * Minute;
        }
        var before = _inner.Calls;
        _inner.Answer = (_, _) => new TaskCompletionSource<IReadOnlyList<byte[]>>().Task;
        async Task AskAsync(int calls)
        {
            await Eventually.Is(() =>
            {
                _ = Record.ExceptionAsync(async () => await _cache.GetAsync("a"));
                return ValueTask.FromResult(_inner.Calls - before == calls);
            });
            _clock.Now += 30 * Second;
            await Task.Delay(50); // Until the timeout is noted.
        }

        for (var i = 1; i <= 10; i++)
        {
            await AskAsync(i);
            _clock.Now += 30 * Second;
        }
        _clock.Now += 15 * Minute - 31 * Second;
        _ = Record.ExceptionAsync(async () => await _cache.GetAsync("a"));
        await Task.Delay(50);
        Assert.Equal(10, _inner.Calls - before);
        _clock.Now += Second;
        await AskAsync(11); // Still hanging. The next is 15 minutes later again.
        _clock.Now += 15 * Minute - Second;
        _ = Record.ExceptionAsync(async () => await _cache.GetAsync("a"));
        await Task.Delay(50);
        Assert.Equal(11, _inner.Calls - before);

        if (wasRemoved) _inner.Fail(new SecretUnavailableException("Gone.") { IsMissing = true });
        else _inner.Give(Seed(2));
        _clock.Now += Second;
        if (wasRemoved) await Eventually.Is(async () => await Record.ExceptionAsync(() => First()) is SecretUnavailableException);
        else Assert.Equal(Seed(2)[0], await First());
        Assert.Equal(12, _inner.Calls - before);
    }

    [Fact]
    public async Task Static_secrets_are_given_by_name()
    {
        var source = new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["a"] = [Seed(1), Seed(2)], ["b"] = [Seed(3)] });
        Assert.Equal([Seed(1), Seed(2)], await source.GetAsync("a"));
        Assert.Equal([Seed(3)], await source.GetAsync("b"));
        Assert.Contains("'A'", (await Assert.ThrowsAsync<SecretUnavailableException>(async () => await source.GetAsync("A"))).Message);
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await source.GetAsync(null!));
    }

    /// <summary>One object for everyone would collect the stack traces of all its callers, and so fill the logs.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_remembered_failure_is_new_for_each_caller(bool isKnown)
    {
        _inner.Fail(isKnown ? null : new IOException());
        var errors = new List<Exception>();
        for (var i = 0; i < 20; i++) errors.Add(await Assert.ThrowsAsync<SecretUnavailableException>(async () => await _cache.GetAsync("a")));
        Assert.Equal((1, 20), (_inner.Calls, errors.Distinct().Count()));
    }

    [Fact]
    public async Task A_store_that_takes_too_long_is_named_as_the_reason()
    {
        _inner.Answer = (_, ct) => Task.Delay(Timeout.Infinite, ct).ContinueWith<IReadOnlyList<byte[]>>(_ => throw new OperationCanceledException(ct), TaskScheduler.Default);
        var get = _cache.GetAsync("a").AsTask();
        await Eventually.Is(() => ValueTask.FromResult(_inner.Calls == 1));
        _clock.Now += TimeSpan.FromSeconds(30);
        Assert.Equal("The secret 'a' is unavailable. It took longer than 30 seconds.", (await Assert.ThrowsAsync<SecretUnavailableException>(() => get.WaitAsync(TimeSpan.FromSeconds(20)))).Message);
    }

    [Fact]
    public void Static_secrets_may_not_be_empty()
    {
        foreach (IReadOnlyList<byte[]> bad in new IReadOnlyList<byte[]>[] { [], [[]], [Seed(1), []], [null!], null! })
            Assert.Throws<ArgumentException>(() => new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["a"] = bad }));
    }

    [Fact]
    public async Task Wiping_a_returned_secret_does_not_wipe_the_stored_one()
    {
        var original = Seed(1);
        var fixedSource = new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["a"] = [original] });
        _inner.Give(original);
        foreach (var source in new ISecretSource[] { fixedSource, _cache })
        {
            Array.Clear((await source.GetAsync("a"))[0]);
            Assert.Equal(Seed(1), (await source.GetAsync("a"))[0]);
        }
        Array.Clear(original);
        foreach (var source in new ISecretSource[] { fixedSource, _cache }) Assert.Equal(Seed(1), (await source.GetAsync("a"))[0]);
    }

    [Fact]
    public async Task Asks_once_and_keeps_the_order()
    {
        _inner.Give(Seed(2), Seed(1));
        for (var i = 0; i < 10; i++) Assert.Equal([Seed(2), Seed(1)], await _cache.GetAsync("a"));
        Assert.Equal(1, _inner.Calls);
    }

    [Fact]
    public async Task Names_are_kept_apart()
    {
        _inner.Answer = (name, _) => name == "bad" ? throw new SecretUnavailableException("No.") : Task.FromResult<IReadOnlyList<byte[]>>([[(byte)name[0]]]);
        Assert.Equal((byte)'a', await First("a"));
        Assert.Equal((byte)'b', await First("b"));
        await Assert.ThrowsAsync<SecretUnavailableException>(() => First("bad"));
        Assert.Equal((byte)'a', await First("a"));
        Assert.Equal(3, _inner.Calls);
    }

    [Fact]
    public async Task Refreshes_after_5_minutes()
    {
        await First();
        _inner.Give(Seed(2));
        _clock.Now += 5 * Minute - Second;
        Assert.Equal(1, await First());
        Assert.Equal(1, _inner.Calls);

        _clock.Now += Second;
        await Eventually.Is(async () => await First() == 2);
        Assert.Equal(2, _inner.Calls);
    }

    [Fact]
    public async Task Nobody_waits_for_a_background_refresh()
    {
        await First();
        var answer = new TaskCompletionSource<IReadOnlyList<byte[]>>();
        _inner.Answer = (_, _) => answer.Task;
        _clock.Now += 5 * Minute;
        for (var i = 0; i < 10; i++) Assert.Equal(1, await First());
        answer.SetResult([Seed(2)]);
        await Eventually.Is(async () => await First() == 2);
        Assert.Equal(2, _inner.Calls);
    }

    [Fact]
    public async Task After_a_quiet_spell_the_first_caller_gets_the_new_value()
    {
        await First();
        _inner.Give(Seed(2));
        _clock.Now += 10 * Minute;
        Assert.Equal(2, await First());
    }

    [Fact]
    public async Task Parallel_callers_share_one_call()
    {
        for (var round = 0; round < 20; round++)
        {
            var inner = new FakeSecrets();
            var cache = new CachedSecretSource(inner, clock: _clock);
            var answer = new TaskCompletionSource<IReadOnlyList<byte[]>>();
            inner.Answer = (_, _) => answer.Task;
            var callers = Enumerable.Range(0, 50).Select(_ => Task.Run(async () => await cache.GetAsync("a"))).ToArray();
            await Eventually.Is(() => ValueTask.FromResult(inner.Calls > 0));
            answer.SetResult([Seed(7)]);
            foreach (var result in await Task.WhenAll(callers)) Assert.Equal(Seed(7), result[0]);
            Assert.Equal(1, inner.Calls);

            _clock.Now += 10 * Minute; // The same for a later refresh.
            await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(async () => await cache.GetAsync("a"))));
            Assert.Equal(2, inner.Calls);
        }
    }

    [Fact]
    public async Task Parallel_callers_share_one_failure()
    {
        var answer = new TaskCompletionSource<IReadOnlyList<byte[]>>();
        _inner.Answer = (_, _) => answer.Task;
        var callers = Enumerable.Range(0, 50).Select(_ => Task.Run(() => First())).ToArray();
        await Eventually.Is(() => ValueTask.FromResult(_inner.Calls > 0));
        answer.SetException(new SecretUnavailableException("Offline."));
        foreach (var caller in callers) await Assert.ThrowsAsync<SecretUnavailableException>(() => caller);
        Assert.Equal(1, _inner.Calls);
    }

    [Fact]
    public async Task Works_through_an_outage_until_24_hours_and_then_recovers()
    {
        await First();
        _inner.Fail();
        for (var minutes = 0; minutes < 24 * 60; minutes += 10)
        {
            Assert.Equal(1, await First());
            _clock.Now += 10 * Minute;
        }
        Assert.Equal(Now.AddHours(24), _clock.Now);
        _clock.Now -= Second;
        Assert.Equal(1, await First());
        _clock.Now += Second;
        await Assert.ThrowsAsync<SecretUnavailableException>(() => First());

        _inner.Give(Seed(2));
        _clock.Now += 5 * Second;
        Assert.Equal(2, await First());
    }

    [Fact]
    public async Task Max_age_counts_from_the_last_success()
    {
        var cache = new CachedSecretSource(_inner, 5 * Minute, 20 * Minute, _clock);
        await cache.GetAsync("a");
        _clock.Now += 15 * Minute;
        await cache.GetAsync("a"); // Loaded again.
        _inner.Fail();
        _clock.Now += 20 * Minute - Second;
        await cache.GetAsync("a");
        _clock.Now += Second;
        await Assert.ThrowsAsync<SecretUnavailableException>(async () => await cache.GetAsync("a"));
    }

    [Fact]
    public async Task During_an_outage_it_tries_again_every_30_seconds()
    {
        await First();
        _inner.Fail();
        _clock.Now += 10 * Minute;
        for (var i = 0; i < 10; i++) Assert.Equal(1, await First());
        Assert.Equal(2, _inner.Calls);
        _clock.Now += 29 * Second;
        await First();
        Assert.Equal(2, _inner.Calls);
        _inner.Give(Seed(2));
        _clock.Now += Second;
        await Eventually.Is(async () => await First() == 2);
        Assert.Equal(3, _inner.Calls);
    }

    [Fact]
    public async Task A_first_failure_is_remembered_for_3_seconds_only()
    {
        _inner.Fail();
        for (var i = 0; i < 10; i++) await Assert.ThrowsAsync<SecretUnavailableException>(() => First());
        Assert.Equal(1, _inner.Calls);
        _inner.Give(Seed(2));
        _clock.Now += 3 * Second - TimeSpan.FromMilliseconds(1);
        await Assert.ThrowsAsync<SecretUnavailableException>(() => First());
        _clock.Now += TimeSpan.FromMilliseconds(1);
        Assert.Equal(2, await First());
    }

    [Fact]
    public async Task Cancelling_one_caller_leaves_the_refresh_running_for_others()
    {
        var answer = new TaskCompletionSource<IReadOnlyList<byte[]>>();
        var innerToken = CancellationToken.None;
        _inner.Answer = (_, ct) => { innerToken = ct; return answer.Task; };
        using var cancel = new CancellationTokenSource();
        var impatient = _cache.GetAsync("a", cancel.Token).AsTask(); // Starts the refresh.
        var patient = First();
        await Eventually.Is(() => ValueTask.FromResult(_inner.Calls > 0));

        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => impatient.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.False(innerToken.IsCancellationRequested);
        answer.SetResult([Seed(4)]);
        Assert.Equal(4, await patient);
        Assert.Equal(1, _inner.Calls);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await _cache.GetAsync("a", cancel.Token));
    }

    [Fact]
    public async Task A_store_that_never_answers_is_given_up_after_30_seconds()
    {
        var hanging = new TaskCompletionSource<IReadOnlyList<byte[]>>(); // Ignores cancellation.
        _inner.Answer = (_, _) => hanging.Task;
        var waiting = First();
        await Eventually.Is(() => ValueTask.FromResult(_inner.Calls == 1));
        _clock.Now += 30 * Second - TimeSpan.FromMilliseconds(1);
        Assert.False(waiting.IsCompleted);
        await Eventually.Is(() =>
        {
            _clock.Now += TimeSpan.FromMilliseconds(1);
            return ValueTask.FromResult(waiting.IsCompleted);
        });
        await Assert.ThrowsAsync<SecretUnavailableException>(() => waiting);

        _inner.Give(Seed(2));
        _clock.Now += 3 * Second;
        Assert.Equal(2, await First());
    }

    [Fact]
    public async Task A_clock_that_goes_back_causes_a_refresh()
    {
        await First();
        _inner.Give(Seed(2));
        _clock.Now -= TimeSpan.FromDays(30);
        await Eventually.Is(async () => await First() == 2);
    }

    [Fact]
    public async Task An_empty_answer_is_a_failure()
    {
        foreach (var bad in new byte[][]?[] { [], [[]], [Seed(1), []], [null!], null })
        {
            var inner = new FakeSecrets();
            inner.Give(bad!);
            await Assert.ThrowsAsync<SecretUnavailableException>(async () => await new CachedSecretSource(inner, clock: _clock).GetAsync("a"));
        }

        await First();
        _inner.Give(Seed(1), []);
        _clock.Now += 10 * Minute;
        Assert.Equal(1, await First()); // Damage does not replace a good value.
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_deleted_secret_is_not_used_again_once_the_store_says_so(bool byException)
    {
        await First();
        if (byException) _inner.Fail(new SecretUnavailableException("Gone.") { IsMissing = true });
        else _inner.Give();
        _clock.Now += 10 * Minute;
        Assert.True((await Assert.ThrowsAsync<SecretUnavailableException>(() => First())).IsMissing);

        _inner.Fail(); // A later outage does not bring it back.
        _clock.Now += 5 * Second;
        Assert.False((await Assert.ThrowsAsync<SecretUnavailableException>(() => First())).IsMissing);
        _inner.Give(Seed(2));
        _clock.Now += 5 * Second;
        Assert.Equal(2, await First());
    }

    [Fact]
    public async Task An_error_never_repeats_the_secret()
    {
        const string secret = "c2VjcmV0LXZhbHVl";
        _inner.Fail(new FormatException($"'{secret}' is not hexadecimal.", new InvalidOperationException(secret)));
        var error = await Assert.ThrowsAsync<SecretUnavailableException>(() => First());
        Assert.Contains("FormatException", error.Message); // Still says what kind of problem it is.
        Assert.DoesNotContain(secret, error.ToString());

        // The store's own explanation is kept, because its contract forbids secrets in it.
        _clock.Now += 5 * Second;
        _inner.Fail(new SecretUnavailableException("Access denied."));
        Assert.Contains("Access denied.", (await Assert.ThrowsAsync<SecretUnavailableException>(() => First())).Message);
    }

    [Fact]
    public async Task Printing_a_source_shows_no_secret()
    {
        var hex = Convert.ToHexString(Seed(1));
        var source = new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["a"] = [Seed(1)] });
        await First();
        foreach (var text in new[] { source.ToString(), _cache.ToString() }) Assert.DoesNotContain(hex, text);
    }

    [Fact]
    public void The_times_must_make_sense()
    {
        Assert.Throws<ArgumentNullException>(() => new CachedSecretSource(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CachedSecretSource(_inner, TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new CachedSecretSource(_inner, 5 * Minute, 5 * Minute - Second));
        _ = new CachedSecretSource(_inner, 5 * Minute, 5 * Minute);
    }

    [Fact]
    public async Task Works_with_the_real_clock() => Assert.Equal(Seed(1), (await new CachedSecretSource(_inner).GetAsync("a"))[0]);
}
