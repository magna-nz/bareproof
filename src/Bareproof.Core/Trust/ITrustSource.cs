using System.Collections.Frozen;

namespace Bareproof.Core.Trust;

public sealed class TrustUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>A wallet maker whose wallets issuers may give credentials to.</summary>
public sealed record WalletAttester(string Name, byte[] PublicKey);

/// <summary>Who is trusted, and for which facts. Anyone not in it is not trusted.</summary>
public sealed record TrustSnapshot(IReadOnlyList<TrustedIssuer> Issuers, IReadOnlyList<WalletAttester> WalletAttesters);

/// <summary>Ask again for every use, so that a removed issuer stops being trusted.</summary>
/// <remarks>List each issuer once, with all its certificates and facts. Proofs from an issuer that is listed twice are refused.</remarks>
public interface ITrustSource
{
    /// <exception cref="TrustUnavailableException">There is no list that is still valid.</exception>
    ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default);
}

/// <summary>A fixed list given in code. Of the checks of <see cref="TrustList.Read"/>, it makes only the ones below.</summary>
public sealed class StaticTrustSource : ITrustSource
{
    private readonly TrustSnapshot _snapshot;

    /// <exception cref="ArgumentException">An issuer is listed twice, or two issuers share a key.</exception>
    /// <exception cref="FormatException">An issuer's certificate is not allowed.</exception>
    public StaticTrustSource(TrustSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        // A copy, so that a later change to the caller's lists cannot get past these checks.
        snapshot = new TrustSnapshot(
            Array.AsReadOnly(snapshot.Issuers.Select(i => new TrustedIssuer(i.Issuer with { Certificates = Array.AsReadOnly(i.Issuer.Certificates.ToArray()) }, i.AllowedClaims.ToFrozenSet())).ToArray()),
            Array.AsReadOnly(snapshot.WalletAttesters.ToArray()));
        // Which certificate is current can only be worked out from all of them together.
        if (snapshot.Issuers.DistinctBy(i => i.Issuer.IssuerId).Count() != snapshot.Issuers.Count)
            throw new ArgumentException("An issuer is listed twice. Put all its certificates and facts in one entry.", nameof(snapshot));
        if (TrustList.ShareKey(snapshot.Issuers)) throw new ArgumentException("Two issuers share a key.", nameof(snapshot));
        _snapshot = snapshot;
    }

    public ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(_snapshot);
}
