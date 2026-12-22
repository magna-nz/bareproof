using System.Security.Cryptography;
using System.Text;
using Bareproof.Core;

namespace Bareproof.Client;

/// <summary>The vault was changed, damaged, or opened with the wrong key.</summary>
public sealed class VaultUnreadableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Software key and credential store in one AES-256-GCM file. The fallback for devices without usable hardware keys:
/// device keys are decrypted into app memory on every use, which a hardware <see cref="IDeviceKeyStore"/> avoids.
/// This class wipes its own copies, but the crypto library and the runtime may leave others until the memory is reused.
/// </summary>
public sealed class EncryptedFileVault(string path, IVaultKeyProvider keyProvider) : IDeviceKeyStore, ICredentialStore
{
    private const int NonceSize = 12, TagSize = 16, MaxEntries = 10_000, MaxHandleBytes = 4096;
    private static readonly byte[] Header = "ZKIDVLT2"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);
    private readonly SemaphoreSlim _gate = new(1, 1);

    private sealed record Slot(StoredCredential Item, bool Used);

    private sealed class Contents
    {
        public Dictionary<string, byte[]> Seeds { get; } = [];
        public List<Slot> Credentials { get; } = [];
    }

    public Task<DeviceKey> CreateAsync(CancellationToken ct = default) => UseAsync(save: true, vault =>
    {
        var seed = MlDsa65.GenerateSeed();
        var handle = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        vault.Seeds.Add(handle, seed);
        return new DeviceKey(handle, MlDsa65.GetPublicKey(seed));
    }, ct);

    public Task<byte[]> SignAsync(string handle, byte[] message, SignaturePurpose purpose, CancellationToken ct = default) =>
        UseAsync(save: false, vault => vault.Seeds.TryGetValue(handle, out var seed)
            ? MlDsa65.Sign(seed, message, purpose)
            : throw new InvalidOperationException("Device key not found."), ct);

    public Task DeleteAsync(string handle, CancellationToken ct = default) => UseAsync(save: true, vault =>
    {
        if (vault.Seeds.Remove(handle, out var seed)) CryptographicOperations.ZeroMemory(seed);
        return true;
    }, ct);

    public Task AddAsync(IReadOnlyList<StoredCredential> credentials, CancellationToken ct = default) => UseAsync(save: true, vault =>
    {
        foreach (var item in credentials)
        {
            if (EncodeHandle(item.KeyHandle).Length is < 1 or > MaxHandleBytes)
                throw new ArgumentException($"A key handle must be 1-{MaxHandleBytes} bytes.");
            if (vault.Credentials.Any(c => c.Item.KeyHandle == item.KeyHandle))
                throw new ArgumentException("A key handle may be used only once.");
            vault.Credentials.Add(new Slot(item, Used: false));
        }
        return true;
    }, ct);

    public Task<StoredCredential?> TakeAsync(string claim, IReadOnlyCollection<string> issuers, long now, CancellationToken ct = default) =>
        UseAsync(save: true, vault =>
        {
            var found = vault.Credentials
                .Where(c => IsAvailable(c, claim, now) && issuers.Contains(c.Item.Credential.IssuerId))
                .MinBy(c => c.Item.Credential.ExpiresAt);
            if (found is null) return null;
            vault.Credentials[vault.Credentials.IndexOf(found)] = found with { Used = true };
            return found.Item;
        }, ct);

    public Task<int> CountAsync(string claim, long now, CancellationToken ct = default) =>
        UseAsync(save: false, vault => vault.Credentials.Count(c => IsAvailable(c, claim, now)), ct);

    public Task<IReadOnlyList<string>> GetExpiredAsync(long now, CancellationToken ct = default) =>
        UseAsync<IReadOnlyList<string>>(save: false, vault =>
            vault.Credentials.Where(c => c.Item.Credential.ExpiresAt <= now).Select(c => c.Item.KeyHandle).ToArray(), ct);

    public Task RemoveAsync(IReadOnlyCollection<string> keyHandles, CancellationToken ct = default) => UseAsync(save: true, vault =>
        vault.Credentials.RemoveAll(c => keyHandles.Contains(c.Item.KeyHandle)), ct);

    private static bool IsAvailable(Slot slot, string claim, long now) =>
        !slot.Used && slot.Item.Credential.Claim == claim && slot.Item.Credential.ExpiresAt > now;

    // Strict: text that would not read back exactly is refused rather than altered.
    private static byte[] EncodeHandle(string handle) => StrictUtf8.GetBytes(handle);

    /// <summary>Loads, runs, optionally saves, then wipes this class's copies of the decrypted keys. One caller at a time, across processes too.</summary>
    private async Task<T> UseAsync<T>(bool save, Func<Contents, T> action, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            await using var processLock = await LockAsync(ct);
            var key = new byte[32]; // Ours to wipe, so a provider that caches its key is unaffected.
            Contents? vault = null;
            try
            {
                await keyProvider.CopyKeyAsync(key, ct);
                if (!key.AsSpan().ContainsAnyExcept((byte)0)) throw new InvalidOperationException("The vault key provider supplied no key.");
                vault = Load(key);
                var result = action(vault);
                if (save) Save(vault, key);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                if (vault is not null)
                    foreach (var seed in vault.Seeds.Values) CryptographicOperations.ZeroMemory(seed);
            }
        }
        finally { _gate.Release(); }
    }

    private async Task<FileStream> LockAsync(CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            try { return OpenPrivate(path + ".lock", FileMode.OpenOrCreate); }
            catch (IOException) when (attempt < 200) { await Task.Delay(25, ct); }
        }
    }

    private Contents Load(byte[] key)
    {
        var vault = new Contents();
        if (!File.Exists(path)) return vault;
        var file = File.ReadAllBytes(path);
        if (file.Length < Header.Length + NonceSize + TagSize || !file.AsSpan(0, Header.Length).SequenceEqual(Header))
            throw new VaultUnreadableException("Not a vault file.");

        var nonce = file.AsSpan(Header.Length, NonceSize);
        var tag = file.AsSpan(Header.Length + NonceSize, TagSize);
        var encrypted = file.AsSpan(Header.Length + NonceSize + TagSize);
        var plain = new byte[encrypted.Length];
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, encrypted, tag, plain, Header);
            var r = new WireReader(plain);
            for (var n = r.Count(0, MaxEntries); n > 0; n--) vault.Seeds.Add(r.Text(64), r.FixedBytes(MlDsa65.SeedSize));
            for (var n = r.Count(0, MaxEntries); n > 0; n--)
                {
                var handle = StrictUtf8.GetString(r.Bytes(MaxHandleBytes));
                vault.Credentials.Add(new Slot(new StoredCredential(handle, Credential.Decode(r.Bytes(Credential.MaxSize))), Used: r.Byte() != 0));
            }
            r.End();
            return vault;
        }
        catch (Exception e) when (e is CryptographicException or MalformedMessageException)
        {
            throw new VaultUnreadableException("Vault is damaged or the key is wrong.", e);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private void Save(Contents vault, byte[] key)
    {
        if (vault.Seeds.Count > MaxEntries || vault.Credentials.Count > MaxEntries) throw new InvalidOperationException("Vault is full.");
        using var w = new WireWriter();
        w.Int32(vault.Seeds.Count);
        foreach (var (handle, seed) in vault.Seeds) w.Text(handle).Bytes(seed);
        w.Int32(vault.Credentials.Count);
        foreach (var (item, used) in vault.Credentials)
            w.Bytes(EncodeHandle(item.KeyHandle)).Bytes(item.Credential.Encode()).Byte(used ? (byte)1 : (byte)0);

        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var tag = new byte[TagSize];
        var encrypted = new byte[w.Written.Length];
        using (var aes = new AesGcm(key, TagSize)) aes.Encrypt(nonce, w.Written, encrypted, tag, Header);

        // Write a new file, then swap it in, so a crash or power cut leaves either the old vault or the new one.
        var temp = path + ".tmp";
        using (var stream = OpenPrivate(temp, FileMode.Create))
        {
            stream.Write(Header);
            stream.Write(nonce);
            stream.Write(tag);
            stream.Write(encrypted);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temp, path, overwrite: true);
        FileDurability.FlushFolder(Path.GetDirectoryName(Path.GetFullPath(path))!);
    }

    private static FileStream OpenPrivate(string file, FileMode mode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(file, options);
    }
}
