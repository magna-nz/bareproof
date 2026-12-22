using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Bareproof.Core;
using Bareproof.Core.Keys;

namespace Bareproof.Aws;

/// <summary>Matches ML-DSA-65 keys in AWS KMS to public certificates. Certificates with no key in the list, or a disabled one, count as retired.</summary>
/// <remarks>
/// Each key's public half is read from KMS once. After that, only signing calls KMS, apart from asking once a minute whether a disabled key is back.
/// After a failure, KMS is left alone for 3 seconds, unless the key IDs or certificates change.
/// </remarks>
public sealed class KmsKeyRing : IKeyRing
{
    private sealed record Loaded(string[] KeyIds, byte[][] Certificates, RefreshingCache<KeySet> Keys);

    /// <summary>Nobody waits for a refresh, because a set never becomes wrong: at most, it lacks a key that is back.</summary>
    private static readonly RefreshTimes Times = new(RefreshAfter: TimeSpan.FromMinutes(1), WaitAfter: TimeSpan.MaxValue, Timeout: TimeSpan.FromSeconds(30));

    private readonly ConcurrentDictionary<string, KmsSigningKey> _signers = new(StringComparer.Ordinal);
    private readonly IAmazonKeyManagementService _kms;
    private readonly Func<IReadOnlyList<string>> _keyIds;
    private readonly Func<IReadOnlyList<byte[]>> _certificates;
    private readonly TimeProvider _clock;
    private readonly Lock _lock = new();
    private Loaded? _loaded;

    /// <param name="kms">Stays yours to dispose of.</param>
    /// <param name="keyIds">Key IDs or ARNs, not aliases. Asked on every call, so a key can be added without a restart. Return a new list for a change, rather than editing the old one.</param>
    /// <param name="certificates">Asked on every call, like the key IDs.</param>
    public KmsKeyRing(IAmazonKeyManagementService kms, Func<IReadOnlyList<string>> keyIds, Func<IReadOnlyList<byte[]>> certificates, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(kms);
        ArgumentNullException.ThrowIfNull(keyIds);
        ArgumentNullException.ThrowIfNull(certificates);
        (_kms, _keyIds, _certificates, _clock) = (kms, keyIds, certificates, clock ?? TimeProvider.System);
    }

    /// <exception cref="SigningKeyException">An ID is wrong or an alias, a key is not an ML-DSA-65 signing key, or KMS did not give a public key.</exception>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public async ValueTask<KeySet> GetAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        string[] keyIds = [.. _keyIds()];
        var certificates = SecretVersions.Copy(_certificates());
        RefreshingCache<KeySet> cache;
        lock (_lock)
        {
            if (_loaded is null || !_loaded.KeyIds.SequenceEqual(keyIds) || !SecretVersions.Same(_loaded.Certificates, certificates))
                _loaded = new Loaded(keyIds, certificates, new RefreshingCache<KeySet>(token => LoadAsync(keyIds, certificates, token), (_, _, _) => true, Times, _clock));
            cache = _loaded.Keys;
        }

        var (keys, failure) = await cache.GetAsync(ct).ConfigureAwait(false);
        if (keys is not null) return keys;
        if (failure is TimeoutException)
            throw new SigningKeyException($"AWS KMS did not give the public key of {string.Join(", ", keyIds.Where(id => !_signers.ContainsKey(id)))} within {Times.Timeout.TotalSeconds:0} seconds.", failure);
        ExceptionDispatchInfo.Throw(failure!);
        return null; // Never reached.
    }

    private async Task<KeySet> LoadAsync(string[] keyIds, byte[][] certificates, CancellationToken ct)
    {
        var signers = await Task.WhenAll(keyIds.Distinct().Select(id => LoadSignerAsync(id, ct))).ConfigureAwait(false);
        return KeySet.Match(signers.OfType<KmsSigningKey>(), certificates);
    }

    /// <summary>Null if the key is disabled or due to be deleted. One old key must not stop the others.</summary>
    private async Task<KmsSigningKey?> LoadSignerAsync(string keyId, CancellationToken ct)
    {
        if (_signers.TryGetValue(keyId, out var known)) return known;
        try
        {
            return _signers[keyId] = await KmsSigningKey.LoadAsync(_kms, keyId, ct).ConfigureAwait(false);
        }
        catch (SigningKeyException e) when (e.InnerException is DisabledException or KMSInvalidStateException)
        {
            return null;
        }
    }
}
