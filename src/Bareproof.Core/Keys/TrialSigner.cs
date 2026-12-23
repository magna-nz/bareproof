using Bareproof.Core.Crypto;

namespace Bareproof.Core.Keys;

/// <summary>Finds out whether a key can sign, for health checks. Asks a key at most once a minute, or every 3 seconds while it fails, however often it is called.</summary>
internal sealed class TrialSigner(TimeProvider clock)
{
    /// <summary>Can never pass for a credential, which starts with a CBOR array, or a token, which starts with "eyJ".</summary>
    private static readonly byte[] Message = "Bareproof health check. This is not a credential."u8.ToArray();

    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private readonly Lock _lock = new();
    private Trial? _last;

    /// <exception cref="SigningKeyException">The key cannot sign.</exception>
    public async Task CheckAsync(ISigningKey key, CancellationToken ct)
    {
        var publicKey = key.PublicKey;
        Trial trial;
        lock (_lock)
        {
            // Not by object, because a key ring may make new ones on every call.
            if (_last is null || !_last.PublicKey.AsSpan().SequenceEqual(publicKey)) _last = new Trial([.. publicKey], clock);
            trial = _last;
            trial.Key = key;
        }
        var (_, failure) = await trial.Result.GetAsync(ct).ConfigureAwait(false);
        if (failure is null) return;
        throw failure switch
        {
            RefreshTimeoutException => new SigningKeyException($"The current key did not sign within {Timeout.TotalSeconds:0} seconds.", failure),
            SigningKeyException known => known.Copy(),
            _ => new SigningKeyException($"The current key failed with {failure.GetType().Name}.", failure),
        };
    }

    private static async Task<ISigningKey> SignAsync(ISigningKey key, CancellationToken ct)
    {
        var signature = await key.SignAsync([.. Message], ct).ConfigureAwait(false);
        return MlDsa.Verify(key.PublicKey, Message, signature) ? key : throw new SigningKeyException("The current key made a signature that is not valid.");
    }

    private sealed class Trial
    {
        private volatile ISigningKey? _key;

        public Trial(byte[] publicKey, TimeProvider clock)
        {
            PublicKey = publicKey;
            Result = new RefreshingCache<ISigningKey>(ct => SignAsync(_key!, ct), (_, _, _) => true, new RefreshTimes(Interval, Interval, Timeout), clock, isGone: _ => true);
        }

        public byte[] PublicKey { get; }
        public RefreshingCache<ISigningKey> Result { get; }
        /// <summary>The newest object for this key. An older one may no longer work.</summary>
        public ISigningKey Key { set => _key = value; }
    }
}
