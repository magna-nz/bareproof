using Bareproof.Core.Crypto;

namespace Bareproof.Core.Keys;

/// <param name="Keys">Keys that can sign, with their certificates.</param>
/// <param name="RetiredCertificates">Still trusted, but their keys no longer sign.</param>
public sealed record KeySet(IReadOnlyList<CertifiedKey> Keys, IReadOnlyList<byte[]> RetiredCertificates)
{
    /// <summary>The key whose certificate section 4 calls current.</summary>
    /// <remarks>Never falls back to another key. Everyone else expects the current one.</remarks>
    /// <exception cref="InvalidOperationException">There is none, or its key cannot sign.</exception>
    public CertifiedKey Current(DateTimeOffset now)
    {
        CertificateInfo[] infos;
        try
        {
            infos = CertificateSchedule.ReadAll([.. Keys.Select(k => k.CertificateDer), .. RetiredCertificates]);
        }
        catch (FormatException e)
        {
            throw new InvalidOperationException($"There is no current certificate. {e.Message}", e);
        }

        if (CertificateSchedule.CurrentIndex(infos, now) is not { } index) throw new InvalidOperationException("No certificate has started by this Monday.");
        if (index >= Keys.Count) throw new InvalidOperationException("The current certificate's key is missing or disabled.");
        if (!IsPair(Keys[index], infos[index])) throw new InvalidOperationException("The current certificate is for another key.");
        return Keys[index];
    }

    /// <summary>Pairs each certificate with the key it is for. Certificates with no key count as retired.</summary>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    internal static KeySet Match(IEnumerable<ISigningKey> signers, IReadOnlyList<byte[]> certificates)
    {
        var infos = CertificateSchedule.ReadAll(certificates);
        var byPublicKey = new Dictionary<string, ISigningKey>();
        foreach (var signer in signers) byPublicKey[Convert.ToHexString(signer.PublicKey)] = signer;

        var (keys, retired) = (new List<CertifiedKey>(), new List<byte[]>());
        foreach (var (der, info) in certificates.Zip(infos))
        {
            if (byPublicKey.TryGetValue(Convert.ToHexString(info.PublicKey), out var signer)) keys.Add(new CertifiedKey(signer, der));
            else retired.Add(der);
        }
        return new KeySet(keys.AsReadOnly(), retired.AsReadOnly());
    }

    internal static bool IsPair(CertifiedKey key, CertificateInfo certificate) => certificate.PublicKey.AsSpan().SequenceEqual(key.Key.PublicKey);
}

/// <summary>An issuer's or site's keys. Ask again for every use, so that keys rotate without a restart.</summary>
public interface IKeyRing
{
    ValueTask<KeySet> GetAsync(CancellationToken ct = default);
}

/// <summary>Keys given in code. They change only with a restart.</summary>
public sealed class StaticKeyRing : IKeyRing
{
    private readonly KeySet _keys;

    /// <exception cref="ArgumentException">There are no keys, or a certificate is for another key.</exception>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public StaticKeyRing(params CertifiedKey[] keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (keys.Length == 0) throw new ArgumentException("At least one key is needed.", nameof(keys));
        var infos = CertificateSchedule.ReadAll([.. keys.Select(k => k.CertificateDer)]);
        if (!keys.Zip(infos, KeySet.IsPair).All(pair => pair)) throw new ArgumentException("A certificate is for another key.", nameof(keys));
        _keys = new KeySet(Array.AsReadOnly([.. keys]), []);
    }

    public ValueTask<KeySet> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(_keys);
}
