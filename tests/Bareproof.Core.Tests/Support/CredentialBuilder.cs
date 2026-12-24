using System.Security.Cryptography;
using Bareproof.Core.Crypto;
using static Bareproof.Core.Tests.Support.Cbor;

namespace Bareproof.Core.Tests.Support;

/// <summary>
/// Writes a credential by hand and signs it properly. Tests change one part first, so that only the check under test
/// can refuse it. Unchanged, it gives a valid credential.
/// </summary>
internal sealed class CredentialBuilder
{
    public const string Type = "eu.europa.ec.av.1";

    public Fields Top { get; } = new();
    public Fields Item { get; } = new Fields()
        .Set("digestID", Int(0)).Set("random", Bytes(new byte[32])).Set("elementIdentifier", Text("age_over_18")).Set("elementValue", True);
    public Fields ProtectedHeaders { get; } = new Fields().Set(1, Int(-49));
    public Fields UnprotectedHeaders { get; } = new Fields().Set(33, Bytes(TestKeys.IssuerCertificate));
    public Fields Mso { get; } = new Fields().Set("version", Text("1.0")).Set("digestAlgorithm", Text("SHA-256")).Set("docType", Text(Type));
    public Fields KeyInfo { get; } = new();
    public Fields DeviceKey { get; } = new Fields().Set(1, Int(7)).Set(3, Int(-49)).Set(-1, Bytes(TestKeys.Device.PublicKey));
    public Fields Validity { get; } = new Fields()
        .Set("signed", Date("2026-12-21T00:00:00Z")).Set("validFrom", Date("2026-12-21T00:00:00Z")).Set("validUntil", Date("2027-01-11T00:00:00Z"));

    /// <summary>Writes issuerAuth before nameSpaces, which no signature covers.</summary>
    public bool IsOuterReversed { get; set; }
    /// <summary>Extra items after the first, in the same namespace. Digests are added for them.</summary>
    public List<Fields> MoreItems { get; } = [];
    /// <summary>Replaces the whole nameSpaces value.</summary>
    public byte[]? NameSpaces { get; set; }
    /// <summary>Replaces the whole valueDigests value.</summary>
    public byte[]? ValueDigests { get; set; }
    /// <summary>Replaces the signed payload. The signature covers the replacement.</summary>
    public byte[]? Payload { get; set; }
    public byte[]? Signature { get; set; }
    public byte[] Seed { get; set; } = TestKeys.IssuerSeed;

    public byte[] EncodedItem => Embedded(Item.Encode());

    public byte[] Build()
    {
        byte[][] items = [EncodedItem, .. MoreItems.Select(i => Embedded(i.Encode()))];
        Mso.Set("valueDigests", ValueDigests ?? Map((Text(Type), Map([.. items.Select((item, i) => (Int(i), Bytes(SHA256.HashData(item))))]))));
        Mso.Set("deviceKeyInfo", KeyInfo.Set("deviceKey", DeviceKey.Encode()).Encode());
        Mso.Set("validityInfo", Validity.Encode());

        var payload = Payload ?? Bytes(Embedded(Mso.Encode()));
        var headers = Bytes(ProtectedHeaders.Encode());
        var signature = Signature ?? MlDsa.Sign(Seed, List(Text("Signature1"), headers, Bytes([]), payload));

        var outer = new Fields()
            .Set("nameSpaces", NameSpaces ?? Map((Text(Type), List(items))))
            .Set("issuerAuth", List(headers, UnprotectedHeaders.Encode(), payload, Bytes(signature)))
            .Merge(Top);
        if (IsOuterReversed) outer.Reverse();
        return outer.Encode();
    }
}

/// <summary>As <see cref="CredentialBuilder"/>, for a device response.</summary>
internal sealed class ResponseBuilder
{
    public static readonly byte[] Transcript = Mdoc.SessionTranscript.ForRedirect("x509_san_dns:shop.example", "nonce", null, "https://shop.example/response");

    /// <summary>What the device signs.</summary>
    public byte[] Session { get; set; } = Transcript;
    public CredentialBuilder Credential { get; } = new();
    public Fields Top { get; } = new Fields().Set("version", Text("1.0")).Set("status", Int(0));
    public Fields Document { get; } = new Fields().Set("docType", Text(CredentialBuilder.Type));
    public Fields DeviceSigned { get; } = new();
    public Fields DeviceAuth { get; } = new();
    public Fields DeviceNamespaces { get; } = new();
    public Fields ProtectedHeaders { get; } = new Fields().Set(1, Int(-49));
    public Fields UnprotectedHeaders { get; } = new();
    public byte[] Payload { get; set; } = Null;
    public string SignedDocType { get; set; } = CredentialBuilder.Type;

    public byte[] Build()
    {
        var namespaces = Embedded(DeviceNamespaces.Encode());
        var headers = Bytes(ProtectedHeaders.Encode());
        var authentication = Embedded(List(Text("DeviceAuthentication"), Session, Text(SignedDocType), namespaces));
        var signature = MlDsa.Sign(TestKeys.DeviceSeed, List(Text("Signature1"), headers, Bytes([]), Bytes(authentication)));

        DeviceAuth.Set("deviceSignature", List(headers, UnprotectedHeaders.Encode(), Payload, Bytes(signature)));
        DeviceSigned.Set("nameSpaces", namespaces).Set("deviceAuth", DeviceAuth.Encode());
        Document.Set("issuerSigned", Credential.Build()).Set("deviceSigned", DeviceSigned.Encode());
        return new Fields().Set("documents", List(Document.Encode())).Merge(Top).Encode();
    }
}
