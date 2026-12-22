using Bareproof.Core;

namespace Bareproof.Client;

/// <param name="Handle">Names the key in its store: 1-4096 bytes as UTF-8, unique per key.</param>
/// <param name="PublicKey">The ML-DSA-65 public key.</param>
public sealed record DeviceKey(string Handle, byte[] PublicKey);

/// <summary>Creates and uses device keys. Implement over the Secure Enclave or Android Keystore so keys cannot leave the hardware.</summary>
public interface IDeviceKeyStore
{
    Task<DeviceKey> CreateAsync(CancellationToken ct = default);

    /// <summary>ML-DSA-65 signature using <see cref="MlDsa65.Context"/> for the given purpose.</summary>
    Task<byte[]> SignAsync(string handle, byte[] message, SignaturePurpose purpose, CancellationToken ct = default);

    /// <summary>Destroys a key. Does nothing if it is already gone.</summary>
    Task DeleteAsync(string handle, CancellationToken ct = default);
}

public sealed record StoredCredential(string KeyHandle, Credential Credential);

/// <summary>Holds credentials until they are used and their keys destroyed.</summary>
public interface ICredentialStore
{
    /// <summary>Saves all or none. Must refuse anything it could not read back.</summary>
    Task AddAsync(IReadOnlyList<StoredCredential> credentials, CancellationToken ct = default);

    /// <summary>
    /// Marks one matching credential as used and returns it, soonest expiry first. The mark must be on disk before this
    /// returns, so a crash can waste a credential but never cause one to be shown twice. The entry stays until
    /// <see cref="RemoveAsync"/>, so an interrupted cleanup still knows which key to destroy.
    /// </summary>
    Task<StoredCredential?> TakeAsync(string claim, IReadOnlyCollection<string> issuers, long now, CancellationToken ct = default);

    /// <summary>Counts unused, unexpired credentials.</summary>
    Task<int> CountAsync(string claim, long now, CancellationToken ct = default);

    /// <summary>Key handles of all expired credentials, used or not.</summary>
    Task<IReadOnlyList<string>> GetExpiredAsync(long now, CancellationToken ct = default);

    /// <summary>Forgets credentials. Call only after destroying their keys.</summary>
    Task RemoveAsync(IReadOnlyCollection<string> keyHandles, CancellationToken ct = default);
}

/// <summary>Supplies the 32-byte key that encrypts a vault. Implement over iOS Keychain or Android Keystore. Never store it beside the vault.</summary>
public interface IVaultKeyProvider
{
    /// <summary>Copies the key into <paramref name="destination"/>, which is exactly 32 bytes. The vault wipes it after use.</summary>
    Task CopyKeyAsync(Memory<byte> destination, CancellationToken ct = default);
}
