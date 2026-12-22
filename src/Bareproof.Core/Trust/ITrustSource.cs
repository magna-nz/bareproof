namespace Bareproof.Core.Trust;

public sealed class TrustUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>A wallet maker whose wallets issuers may give credentials to.</summary>
public sealed record WalletAttester(string Name, byte[] PublicKey);

/// <summary>Who is trusted, and for which facts. Anyone not in it is not trusted.</summary>
public sealed record TrustSnapshot(IReadOnlyList<TrustedIssuer> Issuers, IReadOnlyList<WalletAttester> WalletAttesters);

/// <summary>Ask again for every use, so that a removed issuer stops being trusted.</summary>
public interface ITrustSource
{
    /// <exception cref="TrustUnavailableException">There is no list that is still valid.</exception>
    ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default);
}

/// <summary>A fixed list given in code. It is used as given, without the checks of <see cref="TrustList.Read"/>.</summary>
public sealed class StaticTrustSource : ITrustSource
{
    private readonly TrustSnapshot _snapshot;

    /// <exception cref="ArgumentException">Two issuers share a key.</exception>
    /// <exception cref="FormatException">An issuer's certificate is not allowed.</exception>
    public StaticTrustSource(TrustSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (TrustList.ShareKey(snapshot.Issuers)) throw new ArgumentException("Two issuers share a key.", nameof(snapshot));
        _snapshot = snapshot;
    }

    public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(_snapshot);
}
