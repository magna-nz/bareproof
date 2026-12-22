using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;

namespace Bareproof.Issuer.OpenId;

/// <param name="Id">The random part. Mark it used until <paramref name="ExpiresAt"/>.</param>
internal sealed record CheckedNonce(byte[] Id, DateTimeOffset ExpiresAt);

/// <summary>Nonces that need no storage until they are used, because anyone may ask for one.</summary>
internal sealed class NonceMaker(string issuerId, string secretName, ISecretSource secrets, TimeProvider clock)
{
    private const int RandomSize = 16;
    private const int ExpirySize = 8;
    private const int SignedSize = RandomSize + ExpirySize;
    private const int MinKeySize = 32;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    public async Task<string> CreateAsync(CancellationToken ct)
    {
        var keys = await GetKeysAsync(ct).ConfigureAwait(false);
        var nonce = new byte[SignedSize + HMACSHA256.HashSizeInBytes];
        RandomNumberGenerator.Fill(nonce.AsSpan(0, RandomSize));
        BinaryPrimitives.WriteInt64BigEndian(nonce.AsSpan(RandomSize), (clock.GetUtcNow() + Lifetime).ToUnixTimeSeconds());
        Authenticate(keys[0], nonce.AsSpan(0, SignedSize)).CopyTo(nonce, SignedSize);
        return Base64Url.Encode(nonce);
    }

    /// <summary>Null if we did not make it, or it has expired.</summary>
    public async Task<CheckedNonce?> CheckAsync(string text, CancellationToken ct)
    {
        byte[] nonce;
        try
        {
            nonce = Base64Url.Decode(text);
        }
        catch (MalformedJoseException)
        {
            return null;
        }
        if (nonce.Length != SignedSize + HMACSHA256.HashSizeInBytes) return null;

        var keys = await GetKeysAsync(ct).ConfigureAwait(false);
        var tag = nonce.AsMemory(SignedSize);
        if (!keys.Any(key => CryptographicOperations.FixedTimeEquals(Authenticate(key, nonce.AsSpan(0, SignedSize)), tag.Span))) return null;

        var expiresAt = DateTimeOffset.FromUnixTimeSeconds(BinaryPrimitives.ReadInt64BigEndian(nonce.AsSpan(RandomSize)));
        return clock.GetUtcNow() < expiresAt ? new CheckedNonce(nonce[..RandomSize], expiresAt) : null;
    }

    private async Task<IReadOnlyList<byte[]>> GetKeysAsync(CancellationToken ct)
    {
        var keys = await secrets.GetAsync(secretName, ct).ConfigureAwait(false);
        return keys.Count > 0 && keys.All(k => k.Length >= MinKeySize) ? keys : throw new SecretUnavailableException("A nonce key is shorter than 32 bytes.");
    }

    private byte[] Authenticate(byte[] key, ReadOnlySpan<byte> signedPart) =>
        HMACSHA256.HashData(key, (byte[])[.. "bareproof-nonce"u8, .. Encoding.UTF8.GetBytes(issuerId), .. signedPart]);
}
