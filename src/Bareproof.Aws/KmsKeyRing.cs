using System.Collections.Concurrent;
using Amazon.KeyManagementService;
using Bareproof.Core.Keys;

namespace Bareproof.Aws;

/// <summary>Matches ML-DSA-65 keys in AWS KMS to public certificates. Certificates with no key in the list count as retired.</summary>
/// <remarks>Each key's public half is read from KMS once. After that, only signing calls KMS.</remarks>
public sealed class KmsKeyRing : IKeyRing
{
    private sealed record Loaded(string[] KeyIds, byte[][] Certificates, Task<KeySet> Keys);

    private static readonly TimeSpan LoadTimeout = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<string, KmsSigningKey> _signers = new(StringComparer.Ordinal);
    private readonly IAmazonKeyManagementService _kms;
    private readonly Func<IReadOnlyList<string>> _keyIds;
    private readonly Func<IReadOnlyList<byte[]>> _certificates;
    private readonly Lock _lock = new();
    private Loaded? _loaded;

    /// <param name="kms">Stays yours to dispose of.</param>
    /// <param name="keyIds">Key IDs or ARNs, not aliases. Asked on every call, so a key can be added without a restart.</param>
    /// <param name="certificates">Asked on every call, like the key IDs.</param>
    public KmsKeyRing(IAmazonKeyManagementService kms, Func<IReadOnlyList<string>> keyIds, Func<IReadOnlyList<byte[]>> certificates)
    {
        ArgumentNullException.ThrowIfNull(kms);
        ArgumentNullException.ThrowIfNull(keyIds);
        ArgumentNullException.ThrowIfNull(certificates);
        (_kms, _keyIds, _certificates) = (kms, keyIds, certificates);
    }

    /// <exception cref="ArgumentException">An ID is an alias, or a key is not an ML-DSA-65 signing key.</exception>
    /// <exception cref="AmazonKeyManagementServiceException">KMS refused to give a public key.</exception>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public async ValueTask<KeySet> GetAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        string[] keyIds = [.. _keyIds()];
        var certificates = SecretVersions.Copy(_certificates());
        Task<KeySet> keys;
        lock (_lock)
        {
            // Callers share one load, so a busy server does not flood KMS. After a failure, the next caller tries again.
            if (_loaded is null || _loaded.Keys.IsFaulted || _loaded.Keys.IsCanceled
                || !_loaded.KeyIds.SequenceEqual(keyIds) || !SecretVersions.Same(_loaded.Certificates, certificates))
                _loaded = new Loaded(keyIds, certificates, Task.Run(() => LoadAsync(keyIds, certificates), CancellationToken.None));
            keys = _loaded.Keys;
        }
        return await keys.WaitAsync(ct).ConfigureAwait(false);
    }

    private async Task<KeySet> LoadAsync(string[] keyIds, byte[][] certificates)
    {
        using var timeout = new CancellationTokenSource(LoadTimeout);
        var signers = await Task.WhenAll(keyIds.Distinct().Select(id => LoadSignerAsync(id, timeout.Token))).ConfigureAwait(false);
        return KeySet.Match(signers, certificates);
    }

    private async Task<KmsSigningKey> LoadSignerAsync(string keyId, CancellationToken ct)
    {
        if (_signers.TryGetValue(keyId, out var known)) return known;
        return _signers[keyId] = await KmsSigningKey.LoadAsync(_kms, keyId, ct).ConfigureAwait(false);
    }
}
