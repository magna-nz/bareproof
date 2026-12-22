using Bareproof.Core.Crypto;

namespace Bareproof.Core.Keys;

/// <summary>Matches 32-byte seeds in a secret store to public certificates. Certificates with no seed count as retired.</summary>
/// <remarks>Wrap a remote secret store in <see cref="CachedSecretSource"/> first: this asks for the seeds on every call.</remarks>
public sealed class SecretKeyRing : IKeyRing
{
    private sealed record Loaded(byte[][] Seeds, byte[][] Certificates, KeySet Keys);

    private readonly ISecretSource _secrets;
    private readonly string _secretName;
    private readonly Func<IReadOnlyList<byte[]>> _certificates;
    private readonly Lock _lock = new();
    private Loaded? _loaded;

    /// <param name="certificates">Asked on every call. May return a longer list later, to add a key without a restart.</param>
    public SecretKeyRing(ISecretSource secrets, string secretName, Func<IReadOnlyList<byte[]>> certificates)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentException.ThrowIfNullOrEmpty(secretName);
        ArgumentNullException.ThrowIfNull(certificates);
        (_secrets, _secretName, _certificates) = (secrets, secretName, certificates);
    }

    /// <exception cref="SecretUnavailableException">The seeds cannot be read, or one is not 32 bytes.</exception>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public async ValueTask<KeySet> GetAsync(CancellationToken ct = default)
    {
        var seeds = await _secrets.GetAsync(_secretName, ct).ConfigureAwait(false);
        var certificates = _certificates();
        lock (_lock)
        {
            // Making a key and checking a certificate are slow, so both happen only when something changed.
            if (_loaded is null || !Same(_loaded.Seeds, seeds) || !Same(_loaded.Certificates, certificates)) _loaded = Load(seeds, certificates);
            return _loaded.Keys;
        }
    }

    private Loaded Load(IReadOnlyList<byte[]> seeds, IReadOnlyList<byte[]> certificates)
    {
        if (seeds.Any(s => s.Length != MlDsa.SeedSize))
            throw new SecretUnavailableException($"A version of the secret '{_secretName}' is not a 32-byte seed.");

        byte[][] seedCopies = SecretVersions.Copy(seeds), certificateCopies = SecretVersions.Copy(certificates);
        var infos = CertificateSchedule.ReadAll(certificateCopies);
        var signers = new Dictionary<string, ISigningKey>();
        foreach (var seed in seedCopies)
        {
            var signer = new SoftwareSigningKey(seed);
            signers[Convert.ToHexString(signer.PublicKey)] = signer;
        }

        var (keys, retired) = (new List<CertifiedKey>(), new List<byte[]>());
        foreach (var (der, info) in certificateCopies.Zip(infos))
        {
            if (signers.TryGetValue(Convert.ToHexString(info.PublicKey), out var signer)) keys.Add(new CertifiedKey(signer, der));
            else retired.Add(der);
        }
        return new Loaded(seedCopies, certificateCopies, new KeySet(keys.AsReadOnly(), retired.AsReadOnly()));
    }

    private static bool Same(byte[][] old, IReadOnlyList<byte[]> current) =>
        old.Length == current.Count && old.Zip(current).All(pair => pair.First.AsSpan().SequenceEqual(pair.Second));
}
