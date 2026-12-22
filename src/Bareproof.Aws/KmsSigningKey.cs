using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;

namespace Bareproof.Aws;

/// <summary>An ML-DSA-65 key in AWS KMS. The private key never leaves KMS, and KMS gets only a digest of what it signs.</summary>
public sealed class KmsSigningKey : ISigningKey
{
    /// <summary>The start of every DER public key of this type. The 1952 key bytes follow.</summary>
    private static readonly byte[] PublicKeyHeader = Convert.FromHexString("308207b2300b0609608648016503040312038207a100");

    private readonly IAmazonKeyManagementService _kms;

    private KmsSigningKey(IAmazonKeyManagementService kms, string keyArn, byte[] publicKey) => (_kms, KeyArn, PublicKey) = (kms, keyArn, publicKey);

    /// <summary>The key's full name, as KMS gave it.</summary>
    public string KeyArn { get; }

    public byte[] PublicKey { get; }

    /// <summary>Reads the public key from KMS. Needs the kms:GetPublicKey permission, and signing needs kms:Sign.</summary>
    /// <param name="kms">Stays yours to dispose of.</param>
    /// <param name="keyId">A key ID or key ARN. Not an alias: it could later point to a key that the certificate is not for.</param>
    /// <exception cref="SigningKeyException">The ID is an alias, the key is not an ML-DSA-65 signing key, or KMS refused, for example because of a missing permission.</exception>
    public static async Task<KmsSigningKey> LoadAsync(IAmazonKeyManagementService kms, string keyId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(kms);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        if (keyId.StartsWith("alias/", StringComparison.Ordinal) || keyId.Contains(":alias/", StringComparison.Ordinal))
            throw new SigningKeyException($"'{keyId}' is an alias. Use the key's ID or ARN.");

        var reply = await CallAsync("GetPublicKey", keyId, () => kms.GetPublicKeyAsync(new GetPublicKeyRequest { KeyId = keyId }, ct), ct).ConfigureAwait(false);
        if (reply.KeySpec != KeySpec.ML_DSA_65 || reply.KeyUsage != KeyUsageType.SIGN_VERIFY)
            throw new SigningKeyException($"The KMS key '{keyId}' is {reply.KeySpec} for {reply.KeyUsage}. It must be ML_DSA_65 for SIGN_VERIFY.");
        if (!IsSameKey(reply.KeyId, keyId)) throw new SigningKeyException($"AWS KMS was asked for the key '{keyId}' but answered for '{reply.KeyId}'.");
        return new KmsSigningKey(kms, reply.KeyId, ReadPublicKey(keyId, reply.PublicKey?.ToArray() ?? []));
    }

    /// <exception cref="SigningKeyException">KMS refused, for example because the key is disabled, or its signature is not valid for this key and message.</exception>
    public async Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        // A digest has no size limit, unlike a message, and does not show AWS what is in a credential.
        using var digest = new MemoryStream(MlDsa.GetMessageDigest(PublicKey, message));
        var reply = await CallAsync("Sign", KeyArn, () => _kms.SignAsync(new SignRequest
        {
            KeyId = KeyArn,
            Message = digest,
            MessageType = MessageType.EXTERNAL_MU,
            SigningAlgorithm = SigningAlgorithmSpec.ML_DSA_SHAKE_256,
        }, ct), ct).ConfigureAwait(false);

        var signature = reply.Signature?.ToArray() ?? [];
        return MlDsa.Verify(PublicKey, message, signature) ? signature : throw new SigningKeyException($"AWS KMS returned a signature that is not valid for the key '{KeyArn}'.");
    }

    /// <summary>Gives every failure the key and the AWS error code, because the AWS exception alone names neither.</summary>
    private static async Task<T> CallAsync<T>(string action, string keyId, Func<Task<T>> call, CancellationToken ct)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            var code = e is AmazonServiceException { ErrorCode.Length: > 0 } refusal ? refusal.ErrorCode : e.GetType().Name;
            throw new SigningKeyException($"AWS KMS {action} failed for the key '{keyId}' with {code}.", e);
        }
    }

    /// <summary>KMS answers with the ARN, even if it was asked with the ID.</summary>
    private static bool IsSameKey(string? arn, string keyId) =>
        arn is not null && (keyId.StartsWith("arn:", StringComparison.Ordinal) ? arn == keyId : arn.EndsWith(":key/" + keyId, StringComparison.OrdinalIgnoreCase));

    private static byte[] ReadPublicKey(string keyId, byte[] der) =>
        der.Length == PublicKeyHeader.Length + MlDsa.PublicKeySize && der.AsSpan().StartsWith(PublicKeyHeader)
            ? der[PublicKeyHeader.Length..]
            : throw new SigningKeyException($"AWS KMS returned a public key that is not ML-DSA-65 for the key '{keyId}'.");
}
