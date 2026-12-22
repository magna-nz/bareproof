namespace Bareproof.Core.Crypto;

/// <summary>A key held in memory, for tests and development.</summary>
public sealed class SoftwareSigningKey : ISigningKey
{
    private readonly byte[] _seed;

    public SoftwareSigningKey(byte[] seed)
    {
        PublicKey = MlDsa.GetPublicKey(seed);
        _seed = [.. seed];
    }

    public byte[] PublicKey { get; }

    public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => Task.FromResult(MlDsa.Sign(_seed, message));
}
