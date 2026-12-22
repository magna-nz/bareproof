using System.Runtime.ExceptionServices;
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
    private (ISigningKey Key, RefreshingCache<ISigningKey> Result)? _last;

    /// <summary>Throws what the key threw, or a <see cref="SigningKeyException"/>, if it cannot sign.</summary>
    public async Task CheckAsync(ISigningKey key, CancellationToken ct)
    {
        RefreshingCache<ISigningKey> result;
        lock (_lock)
        {
            if (_last is null || !ReferenceEquals(_last.Value.Key, key))
                _last = (key, new RefreshingCache<ISigningKey>(token => SignAsync(key, token), (_, _, _) => true, new RefreshTimes(Interval, Interval, Timeout), clock, isGone: _ => true));
            result = _last.Value.Result;
        }
        var (_, failure) = await result.GetAsync(ct).ConfigureAwait(false);
        if (failure is TimeoutException) throw new SigningKeyException($"The current key did not sign within {Timeout.TotalSeconds:0} seconds.", failure);
        if (failure is not null) ExceptionDispatchInfo.Throw(failure);
    }

    private static async Task<ISigningKey> SignAsync(ISigningKey key, CancellationToken ct)
    {
        var signature = await key.SignAsync([.. Message], ct).ConfigureAwait(false);
        return MlDsa.Verify(key.PublicKey, Message, signature) ? key : throw new SigningKeyException("The current key made a signature that is not valid.");
    }
}
