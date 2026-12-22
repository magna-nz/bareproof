using System.Security.Cryptography;
using Bareproof.Core;

namespace Bareproof.Issuer;

/// <summary>An issuer signing key. Implement this over an HSM or cloud KMS for production.</summary>
public interface IIssuerSigningKey
{
    IssuerPublicKey Public { get; }
    Task<byte[]> SignCredentialAsync(byte[] message, CancellationToken ct = default);
}

/// <summary>Keeps the private key in process memory. For development and tests only.</summary>
public sealed class SoftwareIssuerSigningKey : IIssuerSigningKey, IDisposable
{
    private readonly byte[] _seed;

    public SoftwareIssuerSigningKey(byte[] seed, DateTimeOffset notAfter)
    {
        _seed = (byte[])seed.Clone();
        Public = new IssuerPublicKey(MlDsa65.GetPublicKey(_seed), notAfter.ToUnixTimeSeconds());
    }

    public static SoftwareIssuerSigningKey Generate(DateTimeOffset notAfter)
    {
        var seed = MlDsa65.GenerateSeed();
        try { return new SoftwareIssuerSigningKey(seed, notAfter); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    public IssuerPublicKey Public { get; }

    public Task<byte[]> SignCredentialAsync(byte[] message, CancellationToken ct = default) =>
        Task.FromResult(MlDsa65.Sign(_seed, message, SignaturePurpose.Credential));

    public void Dispose() => CryptographicOperations.ZeroMemory(_seed);
}
