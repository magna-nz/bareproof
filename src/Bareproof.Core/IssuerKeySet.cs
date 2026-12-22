using System.Security.Cryptography;
using static Bareproof.Core.Protocol;

namespace Bareproof.Core;

/// <summary>A published issuer key. It vouches for no credential that expires after <see cref="NotAfter"/>.</summary>
public sealed record IssuerPublicKey(byte[] PublicKey, long NotAfter)
{
    public byte[] KeyId { get; } = SHA256.HashData(PublicKey);
}

/// <summary>An issuer's public keys and credential lifetime. Must reach clients and verifiers over a trusted channel: it is not self-authenticating.</summary>
/// <param name="CredentialLifetimeDays">How long new credentials last. Published so clients can refuse any other expiry.</param>
/// <param name="Keys">The first key signs all new credentials. The rest only keep older credentials valid.</param>
public sealed record IssuerKeySet(string IssuerId, int CredentialLifetimeDays, IReadOnlyList<IssuerPublicKey> Keys)
{
    public const int MaxKeys = 16;

    public byte[] Encode()
    {
        var w = new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.IssuerKeySet)
            .Text(IssuerId).Int32(CredentialLifetimeDays).Int32(Keys.Count);
        foreach (var key in Keys) w.Bytes(key.PublicKey).Int64(key.NotAfter);
        return w.ToArray();
    }

    public static IssuerKeySet Decode(ReadOnlySpan<byte> data)
    {
        var r = new WireReader(data);
        r.Expect(MessageType.IssuerKeySet);
        var issuerId = r.Text(MaxNameLength);
        var lifetimeDays = r.Count(1, MaxCredentialLifetimeDays);
        var keys = new IssuerPublicKey[r.Count(1, MaxKeys)];
        for (var i = 0; i < keys.Length; i++) keys[i] = new IssuerPublicKey(r.FixedBytes(MlDsa65.PublicKeySize), r.Int64());
        r.End();
        return new IssuerKeySet(issuerId, lifetimeDays, keys);
    }

    /// <summary>True only if this issuer signed the credential with a listed key that covers its expiry date.</summary>
    public bool HasSigned(Credential credential)
    {
        if (credential.IssuerId != IssuerId) return false;
        var key = Keys.FirstOrDefault(k => k.KeyId.AsSpan().SequenceEqual(credential.IssuerKeyId));
        return key is not null
            && credential.ExpiresAt <= key.NotAfter
            && MlDsa65.Verify(key.PublicKey, credential.SignedBytes(), credential.IssuerSignature, SignaturePurpose.Credential);
    }
}
