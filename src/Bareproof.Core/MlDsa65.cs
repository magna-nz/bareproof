using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Bareproof.Core;

/// <summary>What a signature is for. Bound in as the FIPS 204 context, so one kind can never pass as another.</summary>
public enum SignaturePurpose { Credential, Enrollment, Presentation }

/// <summary>The only place that touches the ML-DSA implementation (FIPS 204, ML-DSA-65).</summary>
public static class MlDsa65
{
    public const int SeedSize = 32;
    public const int PublicKeySize = 1952;
    public const int SignatureSize = 3309;

    public static byte[] GenerateSeed() => RandomNumberGenerator.GetBytes(SeedSize);

    public static byte[] GetPublicKey(byte[] seed) => LoadPrivate(seed).GetPublicKeyEncoded();

    public static byte[] Sign(byte[] seed, ReadOnlySpan<byte> message, SignaturePurpose purpose)
    {
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(true, new ParametersWithContext(LoadPrivate(seed), Context(purpose)));
        signer.BlockUpdate(message);
        return signer.GenerateSignature();
    }

    public static bool Verify(byte[] publicKey, ReadOnlySpan<byte> message, byte[] signature, SignaturePurpose purpose)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(false, new ParametersWithContext(
            MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKey), Context(purpose)));
        signer.BlockUpdate(message);
        return signer.VerifySignature(signature);
    }

    /// <summary>The exact context bytes. Platform signers (e.g. a hardware key) must pass these to their own API.</summary>
    public static byte[] Context(SignaturePurpose purpose) => purpose switch
    {
        SignaturePurpose.Credential => "zkid/v1/credential"u8.ToArray(),
        SignaturePurpose.Enrollment => "zkid/v1/enrollment"u8.ToArray(),
        SignaturePurpose.Presentation => "zkid/v1/presentation"u8.ToArray(),
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    private static MLDsaPrivateKeyParameters LoadPrivate(byte[] seed)
    {
        if (seed.Length != SeedSize) throw new ArgumentException("Seed must be 32 bytes.", nameof(seed));
        return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
    }
}
