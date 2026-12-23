using System.Collections.Concurrent;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Bareproof.Core;
using Bareproof.Core.Keys;

namespace Bareproof.Aws;

/// <summary>Matches ML-DSA-65 keys in AWS KMS to public certificates. Certificates with no key in the list, or a disabled one, count as retired.</summary>
/// <remarks>
/// Each key's public half is read from KMS once. After that, only signing calls KMS, apart from asking about once a minute whether a disabled key is back.
/// After a failure, KMS is left alone for 3 seconds, unless the key IDs or certificates change.
/// </remarks>
public sealed class KmsKeyRing : IKeyRing
{
    /// <summary>Callers wait for a refresh only after a quiet spell, when a key may have been enabled again long ago. And not for long: the keys they have still work.</summary>
    private static readonly RefreshTimes Times = new(RefreshAfter: TimeSpan.FromMinutes(1), WaitAfter: TimeSpan.FromMinutes(2), Timeout: TimeSpan.FromSeconds(30), MaxWait: TimeSpan.FromSeconds(2));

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
        Loaded loaded;
        lock (_lock)
        {
            if (_loaded is null || !_loaded.KeyIds.SequenceEqual(keyIds) || !SecretVersions.Same(_loaded.Certificates, certificates))
                _loaded = new Loaded(this, keyIds, certificates);
            loaded = _loaded;
        }

        var (keys, failure) = await loaded.Keys.GetAsync(ct).ConfigureAwait(false);
        return keys ?? throw (failure switch
        {
            RefreshTimeoutException timeout => new SigningKeyException($"AWS KMS did not give the public key of {timeout.Detail} within {Times.Timeout.TotalSeconds:0} seconds.", failure),
            SigningKeyException known => known.Copy(),
            FormatException => new FormatException(failure.Message, failure),
            _ => new SigningKeyException($"The AWS KMS keys could not be loaded because of {failure!.GetType().Name}.", failure),
        });
    }

    /// <summary>Null if the key is disabled or due to be deleted. One old key must not stop the others.</summary>
    private async Task<KmsSigningKey?> LoadSignerAsync(string keyId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(keyId)) throw new SigningKeyException("An AWS KMS key ID in the list is blank.");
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

    /// <summary>What one list of key IDs and certificates led to.</summary>
    private sealed class Loaded
    {
        /// <summary>The keys that the newest load still waits for.</summary>
        private volatile ConcurrentDictionary<string, bool> _unanswered = [];

        public Loaded(KmsKeyRing ring, string[] keyIds, byte[][] certificates)
        {
            (KeyIds, Certificates) = (keyIds, certificates);
            Keys = new RefreshingCache<KeySet>(ct => LoadAsync(ring, ct), (_, _, _) => true, Times, ring._clock, describeTimeout: () => string.Join(", ", _unanswered.Keys.Order(StringComparer.Ordinal)));
        }

        public string[] KeyIds { get; }
        public byte[][] Certificates { get; }
        public RefreshingCache<KeySet> Keys { get; }

        private async Task<KeySet> LoadAsync(KmsKeyRing ring, CancellationToken ct)
        {
            string[] keyIds = [.. KeyIds.Distinct()];
            var unanswered = new ConcurrentDictionary<string, bool>(keyIds.Where(id => id is not null).Select(id => KeyValuePair.Create(id, true)));
            _unanswered = unanswered;
            var signers = await Task.WhenAll(keyIds.Select(async id =>
            {
                try
                {
                    return await ring.LoadSignerAsync(id, ct).ConfigureAwait(false);
                }
                finally
                {
                    if (id is not null && !ct.IsCancellationRequested) unanswered.TryRemove(id, out _); // Otherwise it was too late.
                }
            })).ConfigureAwait(false);
            return KeySet.Match(signers.OfType<KmsSigningKey>(), Certificates);
        }
    }
}
