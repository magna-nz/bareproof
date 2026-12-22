using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Bareproof.Core.Crypto;

/// <summary>ML-DSA-65 with an empty context. The only new code that touches BouncyCastle signatures.</summary>
public static class MlDsa
{
    internal const int SeedSize = 32;
    internal const int PublicKeySize = 1952;
    internal const int SignatureSize = 3309;

    public static byte[] GenerateSeed() => RandomNumberGenerator.GetBytes(SeedSize);

    public static byte[] GetPublicKey(byte[] seed) => LoadPrivate(seed).GetPublicKeyEncoded();

    public static byte[] Sign(byte[] seed, ReadOnlySpan<byte> message)
    {
        // Without a ParametersWithContext wrapper, the signer uses the empty context that RFC 9964 requires.
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(true, LoadPrivate(seed));
        signer.BlockUpdate(message);
        return signer.GenerateSignature();
    }

    /// <summary>False, never an exception, for a bad key, signature or size.</summary>
    public static bool Verify(byte[] publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey is not { Length: PublicKeySize } || signature.Length != SignatureSize) return false;
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKey));
        signer.BlockUpdate(message);
        return signer.VerifySignature(signature.ToArray());
    }

    internal static void RequirePublicKey(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.Length != PublicKeySize) throw new ArgumentException("Public key must be 1952 bytes.", nameof(publicKey));
    }

    private static MLDsaPrivateKeyParameters LoadPrivate(byte[] seed)
    {
        ArgumentNullException.ThrowIfNull(seed);
        if (seed.Length != SeedSize) throw new ArgumentException("Seed must be 32 bytes.", nameof(seed));
        return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
    }
}
