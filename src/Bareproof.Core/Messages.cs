using System.Security.Cryptography;
using static Bareproof.Core.Protocol;

namespace Bareproof.Core;

/// <summary>One claim, bound to one device key, signed by an issuer. Used once and then destroyed.</summary>
/// <remarks>Deliberately has no serial number, user ID or issue time: each would help track the user.</remarks>
public sealed record Credential(
    string IssuerId, byte[] IssuerKeyId, string Claim, byte[] DevicePublicKey, long ExpiresAt, byte[] IssuerSignature)
{
    public const int MaxSize = 8192;

    public byte[] SignedBytes() => SignedBytes(IssuerId, IssuerKeyId, Claim, DevicePublicKey, ExpiresAt);

    public static byte[] SignedBytes(string issuerId, byte[] issuerKeyId, string claim, byte[] devicePublicKey, long expiresAt) =>
        new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.Credential)
            .Text(issuerId).Bytes(issuerKeyId).Text(claim).Bytes(devicePublicKey).Int64(expiresAt).ToArray();

    public byte[] Encode() => new WireWriter().Bytes(SignedBytes()).Bytes(IssuerSignature).ToArray();

    public static Credential Decode(ReadOnlySpan<byte> data)
    {
        var outer = new WireReader(data);
        var body = outer.Bytes(MaxSize);
        var signature = outer.FixedBytes(MlDsa65.SignatureSize);
        outer.End();

        var r = new WireReader(body);
        r.Expect(MessageType.Credential);
        var credential = new Credential(r.Text(MaxNameLength), r.FixedBytes(KeyIdSize), r.Text(MaxNameLength),
            r.FixedBytes(MlDsa65.PublicKeySize), r.Int64(), signature);
        r.End();
        return credential;
    }
}

/// <summary>Issuer to client: prove you hold the device keys you want certified.</summary>
public sealed record IssuanceChallenge(string IssuerId, byte[] Nonce)
{
    public byte[] Encode() => new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.IssuanceChallenge)
        .Text(IssuerId).Bytes(Nonce).ToArray();

    public static IssuanceChallenge Decode(ReadOnlySpan<byte> data)
    {
        var r = new WireReader(data);
        r.Expect(MessageType.IssuanceChallenge);
        var value = new IssuanceChallenge(r.Text(MaxNameLength), r.FixedBytes(NonceSize));
        r.End();
        return value;
    }

    /// <summary>What each device key signs to prove possession.</summary>
    public byte[] TranscriptFor(string claim, byte[] devicePublicKey) =>
        new WireWriter().Bytes(Encode()).Text(claim).Bytes(devicePublicKey).ToArray();
}

public sealed record DeviceKeyProof(byte[] PublicKey, byte[] Signature);

/// <summary>Client to issuer: device keys to certify for one claim.</summary>
public sealed record IssuanceRequest(byte[] Nonce, string Claim, IReadOnlyList<DeviceKeyProof> Keys)
{
    public byte[] Encode()
    {
        var w = new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.IssuanceRequest)
            .Bytes(Nonce).Text(Claim).Int32(Keys.Count);
        foreach (var key in Keys) w.Bytes(key.PublicKey).Bytes(key.Signature);
        return w.ToArray();
    }

    public static IssuanceRequest Decode(ReadOnlySpan<byte> data)
    {
        var r = new WireReader(data);
        r.Expect(MessageType.IssuanceRequest);
        var nonce = r.FixedBytes(NonceSize);
        var claim = r.Text(MaxNameLength);
        var keys = new DeviceKeyProof[r.Count(1, MaxBatchSize)];
        for (var i = 0; i < keys.Length; i++)
            keys[i] = new DeviceKeyProof(r.FixedBytes(MlDsa65.PublicKeySize), r.FixedBytes(MlDsa65.SignatureSize));
        r.End();
        return new IssuanceRequest(nonce, claim, keys);
    }
}

/// <summary>Issuer to client: the signed batch, in the order the keys were sent.</summary>
public sealed record IssuanceResponse(IReadOnlyList<Credential> Credentials)
{
    public byte[] Encode()
    {
        var w = new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.IssuanceResponse).Int32(Credentials.Count);
        foreach (var credential in Credentials) w.Bytes(credential.Encode());
        return w.ToArray();
    }

    public static IssuanceResponse Decode(ReadOnlySpan<byte> data)
    {
        var r = new WireReader(data);
        r.Expect(MessageType.IssuanceResponse);
        var credentials = new Credential[r.Count(1, MaxBatchSize)];
        for (var i = 0; i < credentials.Length; i++) credentials[i] = Credential.Decode(r.Bytes(Credential.MaxSize));
        r.End();
        return new IssuanceResponse(credentials);
    }
}

/// <summary>Verifier to client: prove this one claim, to this audience, once.</summary>
public sealed record PresentationRequest(
    string Audience, string Claim, IReadOnlyList<string> AcceptedIssuers, byte[] Nonce, long ExpiresAt)
{
    public const int MaxIssuers = 32;

    public byte[] Encode()
    {
        var w = new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.PresentationRequest)
            .Text(Audience).Text(Claim).Int32(AcceptedIssuers.Count);
        foreach (var issuer in AcceptedIssuers) w.Text(issuer);
        return w.Bytes(Nonce).Int64(ExpiresAt).ToArray();
    }

    public static PresentationRequest Decode(ReadOnlySpan<byte> data)
    {
        var r = new WireReader(data);
        r.Expect(MessageType.PresentationRequest);
        var audience = r.Text(MaxNameLength);
        var claim = r.Text(MaxNameLength);
        var issuers = new string[r.Count(1, MaxIssuers)];
        for (var i = 0; i < issuers.Length; i++) issuers[i] = r.Text(MaxNameLength);
        var value = new PresentationRequest(audience, claim, issuers, r.FixedBytes(NonceSize), r.Int64());
        r.End();
        return value;
    }

    /// <summary>What the device key signs: the whole request plus the exact credential shown.</summary>
    public byte[] TranscriptFor(Credential credential) =>
        new WireWriter().Bytes(Encode()).Bytes(SHA256.HashData(credential.Encode())).ToArray();
}

/// <summary>Client to verifier: one credential and a device signature over the request.</summary>
public sealed record PresentationResponse(byte[] Nonce, Credential Credential, byte[] DeviceSignature)
{
    public byte[] Encode() => new WireWriter().Byte(Protocol.Version).Byte((byte)MessageType.PresentationResponse)
        .Bytes(Nonce).Bytes(Credential.Encode()).Bytes(DeviceSignature).ToArray();

    public static PresentationResponse Decode(ReadOnlySpan<byte> data)
    {
        var r = new WireReader(data);
        r.Expect(MessageType.PresentationResponse);
        var value = new PresentationResponse(r.FixedBytes(NonceSize), Credential.Decode(r.Bytes(Credential.MaxSize)),
            r.FixedBytes(MlDsa65.SignatureSize));
        r.End();
        return value;
    }
}
