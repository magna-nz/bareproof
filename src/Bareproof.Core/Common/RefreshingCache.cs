namespace Bareproof.Core;

/// <param name="RefreshAfter">When a value is due to be loaded again.</param>
/// <param name="WaitAfter">
/// Callers wait for a refresh if the value is this old, or, after a failure, if nothing has been tried for this long.
/// Otherwise it runs in the background.
/// </param>
/// <param name="MaxWait">How long after a refresh began a caller waits for it, if there is a value to use instead. Null to wait until it ends.</param>
/// <param name="Timeout">For one refresh, even if the loader ignores cancellation or blocks its thread.</param>
internal sealed record RefreshTimes(TimeSpan RefreshAfter, TimeSpan WaitAfter, TimeSpan Timeout, TimeSpan? MaxWait = null);

/// <summary>A refresh took too long. Its own type, because a loader can throw a <see cref="TimeoutException"/> of its own after any time.</summary>
/// <param name="detail">What was still missing at that moment, if the loader says.</param>
internal sealed class RefreshTimeoutException(TimeSpan timeout, string? detail, Exception inner)
    : TimeoutException($"It took longer than {timeout.TotalSeconds:0} seconds.", inner)
{
    public string? Detail { get; } = detail;
}

/// <summary>Keeps one value fresh. However many callers ask, one refresh runs at a time, and a failed one keeps the old value.</summary>
/// <param name="isUsable">Given the value, when its load began, and now.</param>
/// <param name="isGone">Whether a failure means that the old value must not be used any more.</param>
/// <param name="describeTimeout">What a load is still waiting for. Asked at the moment that it takes too long.</param>
internal sealed class RefreshingCache<T>(
    Func<CancellationToken, Task<T>> load, Func<T, DateTimeOffset, DateTimeOffset, bool> isUsable, RefreshTimes times, TimeProvider clock,
    Func<Exception, bool>? isGone = null, Func<string>? describeTimeout = null) where T : class
{
    private static readonly TimeSpan RetryWithValue = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RetryWithoutValue = TimeSpan.FromSeconds(3);

    /// <summary>
    /// A loader may ignore its timeout and never finish. It could hold a thread, so every try could take one more. After this many, tries are rare.
    /// They do not stop, because the service may work again while the old loads stay stuck.
    /// </summary>
    private const int ManyUnfinishedLoads = 10;
    private static readonly TimeSpan RetryWithManyUnfinished = TimeSpan.FromMinutes(15);

    private readonly Lock _lock = new();
    private T? _value;
    private DateTimeOffset _loadedAt;
    private DateTimeOffset? _lastTried;
    private Exception? _failure; // From the last attempt. Null if it worked.
    private Task? _refresh;
    private DateTimeOffset _refreshBeganAt;
    private int _unfinishedLoads;

    /// <summary>A usable value, or why there is none. Every caller gets the same exception, so wrap or copy it instead of throwing it. Cancelling stops only this caller's wait.</summary>
    public async ValueTask<(T? Value, Exception? Failure)> GetAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Task refresh;
        TimeSpan? wait = null;
        lock (_lock)
        {
            var now = clock.GetUtcNow();
            var value = UsableValue(now);
            if (_refresh is null && IsDue(now, value is not null))
                (_refresh, _refreshBeganAt) = (Task.Run(RefreshAsync, CancellationToken.None), now);

            if (value is not null && (_refresh is null || !HasPassed(_failure is null ? _loadedAt : _lastTried, times.WaitAfter, now))) return (value, null);
            if (_refresh is null) return (null, _failure); // It failed a moment ago.
            refresh = _refresh;
            if (value is not null && times.MaxWait is { } longest)
            {
                wait = now < _refreshBeganAt ? longest : _refreshBeganAt + longest - now;
                if (wait <= TimeSpan.Zero) return (value, null);
            }
        }

        try
        {
            await refresh.WaitAsync(wait ?? Timeout.InfiniteTimeSpan, clock, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // The old value will do.
        }
        lock (_lock)
        {
            var value = UsableValue(clock.GetUtcNow());
            return (value, value is null ? _failure : null);
        }
    }

    private async Task RefreshAsync()
    {
        var startedAt = clock.GetUtcNow(); // The value may be as old as this.
        T? value = null;
        Exception? failure = null;
        using var timeout = new CancellationTokenSource(times.Timeout, clock);
        try
        {
            Interlocked.Increment(ref _unfinishedLoads);
            var work = Task.Run(() => load(timeout.Token), CancellationToken.None); // On its own thread, in case it blocks.
            _ = work.ContinueWith(_ => Interlocked.Decrement(ref _unfinishedLoads), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            // It may fail after we stop waiting, when nobody else would look.
            _ = work.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            value = await work.WaitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // Otherwise a slow service looks as if a caller had cancelled.
            failure = e is OperationCanceledException && timeout.IsCancellationRequested ? new RefreshTimeoutException(times.Timeout, describeTimeout?.Invoke(), e) : e;
        }

        lock (_lock)
        {
            if (value is not null) (_value, _loadedAt) = (value, startedAt);
            else if (failure is not null && isGone?.Invoke(failure) == true) _value = null;
            _failure = failure;
            _lastTried = clock.GetUtcNow();
            _refresh = null;
        }
    }

    private T? UsableValue(DateTimeOffset now) => _value is not null && isUsable(_value, _loadedAt, now) ? _value : null;

    private bool IsDue(DateTimeOffset now, bool hasValue)
    {
        if (_failure is not null && Volatile.Read(ref _unfinishedLoads) >= ManyUnfinishedLoads) return HasPassed(_lastTried, RetryWithManyUnfinished, now);
        if (_failure is not null) return HasPassed(_lastTried, !hasValue ? RetryWithoutValue : RetryWithValue < times.RefreshAfter ? RetryWithValue : times.RefreshAfter, now);
        return !hasValue || HasPassed(_loadedAt, times.RefreshAfter, now);
    }

    /// <summary>Also true if the clock went back, because the age is then unknown.</summary>
    private static bool HasPassed(DateTimeOffset? since, TimeSpan time, DateTimeOffset now) => since is null || now < since || now - since >= time;
}
