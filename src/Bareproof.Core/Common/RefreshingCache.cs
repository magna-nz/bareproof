namespace Bareproof.Core;

/// <param name="RefreshAfter">When a value is due to be loaded again.</param>
/// <param name="WaitAfter">
/// Callers wait for a refresh if the value is this old, or, after a failure, if nothing has been tried for this long.
/// Otherwise it runs in the background.
/// </param>
/// <param name="Timeout">For one refresh, even if the loader ignores cancellation or blocks its thread.</param>
internal sealed record RefreshTimes(TimeSpan RefreshAfter, TimeSpan WaitAfter, TimeSpan Timeout);

/// <summary>Keeps one value fresh. However many callers ask, one refresh runs at a time, and a failed one keeps the old value.</summary>
/// <param name="isUsable">Given the value, when its load began, and now.</param>
/// <param name="isGone">Whether a failure means that the old value must not be used any more.</param>
internal sealed class RefreshingCache<T>(
    Func<CancellationToken, Task<T>> load, Func<T, DateTimeOffset, DateTimeOffset, bool> isUsable, RefreshTimes times, TimeProvider clock,
    Func<Exception, bool>? isGone = null) where T : class
{
    private static readonly TimeSpan RetryWithValue = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RetryWithoutValue = TimeSpan.FromSeconds(3);

    private readonly Lock _lock = new();
    private T? _value;
    private DateTimeOffset _loadedAt;
    private DateTimeOffset? _lastTried;
    private Exception? _failure; // From the last attempt. Null if it worked.
    private Task? _refresh;

    /// <summary>A usable value, or why there is none. Every caller gets the same exception, so wrap or copy it instead of throwing it. Cancelling stops only this caller's wait.</summary>
    public async ValueTask<(T? Value, Exception? Failure)> GetAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Task refresh;
        lock (_lock)
        {
            var now = clock.GetUtcNow();
            var value = UsableValue(now);
            if (_refresh is null && IsDue(now, value is not null)) _refresh = Task.Run(RefreshAsync, CancellationToken.None);

            if (value is not null && (_refresh is null || !HasPassed(_failure is null ? _loadedAt : _lastTried, times.WaitAfter, now))) return (value, null);
            if (_refresh is null) return (null, _failure); // It failed a moment ago.
            refresh = _refresh;
        }

        await refresh.WaitAsync(ct).ConfigureAwait(false);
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
            var work = Task.Run(() => load(timeout.Token), CancellationToken.None); // On its own thread, in case it blocks.
            // It may fail after we stop waiting, when nobody else would look.
            _ = work.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            value = await work.WaitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // Otherwise a slow service looks as if a caller had cancelled.
            failure = e is OperationCanceledException && timeout.IsCancellationRequested ? new TimeoutException($"It took longer than {times.Timeout.TotalSeconds:0} seconds.", e) : e;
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
        if (_failure is not null) return HasPassed(_lastTried, !hasValue ? RetryWithoutValue : RetryWithValue < times.RefreshAfter ? RetryWithValue : times.RefreshAfter, now);
        return !hasValue || HasPassed(_loadedAt, times.RefreshAfter, now);
    }

    /// <summary>Also true if the clock went back, because the age is then unknown.</summary>
    private static bool HasPassed(DateTimeOffset? since, TimeSpan time, DateTimeOffset now) => since is null || now < since || now - since >= time;
}
