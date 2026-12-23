using System.Collections.Concurrent;

namespace Bareproof.Core.Keys;

/// <summary>Refreshes in the background and keeps working through a short outage of the secret store.</summary>
/// <remarks>
/// The old value is served while a refresh runs. After a quiet spell of twice <c>refreshAfter</c>, callers wait for the
/// refresh instead, so that a key removed long ago is not used once more. One refresh may take 30 seconds.
/// If the store says that the secret no longer exists, the old value is dropped at once.
/// </remarks>
public sealed class CachedSecretSource : ISecretSource
{
    private static readonly TimeSpan DefaultRefreshAfter = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan DefaultMaxAge = TimeSpan.FromHours(24);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<string, RefreshingCache<byte[][]>> _caches = new(StringComparer.Ordinal);
    private readonly ISecretSource _inner;
    private readonly RefreshTimes _times;
    private readonly TimeSpan _maxAge;
    private readonly TimeProvider _clock;

    /// <param name="refreshAfter">5 minutes if not given.</param>
    /// <param name="maxAge">How long a value may be used without a successful refresh. 24 hours if not given.</param>
    public CachedSecretSource(ISecretSource inner, TimeSpan? refreshAfter = null, TimeSpan? maxAge = null, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(inner);
        var refresh = refreshAfter ?? DefaultRefreshAfter;
        _maxAge = maxAge ?? DefaultMaxAge;
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(refresh, TimeSpan.Zero, nameof(refreshAfter));
        ArgumentOutOfRangeException.ThrowIfLessThan(_maxAge, refresh, nameof(maxAge));
        _inner = inner;
        _times = new RefreshTimes(refresh, WaitAfter: refresh * 2, Timeout);
        _clock = clock ?? TimeProvider.System;
    }

    public async ValueTask<IReadOnlyList<byte[]>> GetAsync(string name, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var cache = _caches.GetOrAdd(name, n => new RefreshingCache<byte[][]>(
            token => LoadAsync(n, token), (_, loadedAt, now) => now - loadedAt < _maxAge, _times, _clock,
            isGone: failure => failure is SecretUnavailableException { IsMissing: true }));

        var (versions, failure) = await cache.GetAsync(ct).ConfigureAwait(false);
        return versions is not null ? SecretVersions.Copy(versions) : throw Unavailable(name, failure);
    }

    private async Task<byte[][]> LoadAsync(string name, CancellationToken ct)
    {
        var versions = await _inner.GetAsync(name, ct).ConfigureAwait(false);
        if (versions is { Count: 0 }) throw new SecretUnavailableException("The secret store has no version of it.") { IsMissing = true };
        return SecretVersions.AreValid(versions) ? SecretVersions.Copy(versions)
            : throw new SecretUnavailableException("The secret store returned an empty version, or nothing.");
    }

    /// <summary>Other exceptions could quote the secret, for example one about bad base64. Only their type is passed on.</summary>
    private static SecretUnavailableException Unavailable(string name, Exception? failure) => failure switch
    {
        SecretUnavailableException known => new($"The secret '{name}' is unavailable: {known.Message}", known) { IsMissing = known.IsMissing },
        RefreshTimeoutException timeout => new($"The secret '{name}' is unavailable. {timeout.Message}"),
        _ => new($"The secret '{name}' is unavailable: {failure?.GetType().Name ?? "it is too old"}."),
    };
}
