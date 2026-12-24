using System.Formats.Cbor;
using System.Security.Cryptography;
using Bareproof.Core.Crypto;

namespace Bareproof.Core.Mdoc;

/// <param name="Value">
/// A bool, string, long, byte[] or null. Any other type is given as its CBOR encoding, in a ReadOnlyMemory of bytes.
/// </param>
public sealed record MdocItem(string Namespace, long DigestId, byte[] Random, string Element, object? Value);

/// <summary>One credential: the claim, and the issuer's signature over it.</summary>
public sealed class IssuerSigned
{
    private const string Path = "issuerSigned";
    private const int RandomSize = 32;

    private readonly List<MdocItem> _items = [];
    private readonly List<ReadOnlyMemory<byte>> _receivedItems = []; // Each 24(IssuerSignedItem) as received, in the same order.
    private readonly List<string> _unknown = [];
    private readonly ReadOnlyMemory<byte> _receivedNamespaces;
    private readonly ReadOnlyMemory<byte> _receivedIssuerAuth;
    private readonly int _namespaceCount;
    private readonly CoseSign1 _issuerAuth;
    private readonly byte[] _payload;
    private readonly MobileSecurityObject _mso;

    /// <param name="cbor">Must not change afterwards.</param>
    internal IssuerSigned(ReadOnlyMemory<byte> cbor)
    {
        var fields = new CborFields(cbor, Path);
        _receivedNamespaces = fields.TakeEncoded("nameSpaces");
        _receivedIssuerAuth = fields.TakeEncoded("issuerAuth");
        _namespaceCount = ReadNamespaces(new CborReader(_receivedNamespaces, CborConformanceMode.Strict));
        _issuerAuth = new CoseSign1(new CborReader(_receivedIssuerAuth, CborConformanceMode.Strict), "issuerAuth", hasCertificate: true, _unknown);
        _payload = _issuerAuth.Payload ?? throw new MalformedMdocException("issuerAuth has no payload.");
        _mso = new MobileSecurityObject(StrictCbor.ReadEmbedded(StrictCbor.Open(_payload)), _unknown);
        fields.ReportRest(_unknown);
    }

    public string DocType => _mso.DocType;
    public IReadOnlyList<MdocItem> Items => _items;
    public byte[] DevicePublicKey => _mso.DevicePublicKey;
    public ValidityPeriod Validity => _mso.Validity;
    public byte[] CertificateDer => _issuerAuth.CertificateDer!;
    public IReadOnlyList<string> UnknownFields => _unknown;

    /// <exception cref="MalformedMdocException"></exception>
    public static IssuerSigned Parse(ReadOnlyMemory<byte> cbor) => StrictCbor.Parse(cbor, bytes => new IssuerSigned(bytes));

    /// <exception cref="ArgumentException">A bad device key, or dates that no issuer may use.</exception>
    public static async Task<byte[]> CreateAsync(CertifiedKey issuer, MdocClaim claim, byte[] devicePublicKey, ValidityPeriod validity, CancellationToken ct = default)
    {
        MlDsa.RequirePublicKey(devicePublicKey);
        if (!validity.IsWeekly()) throw new ArgumentException("Use ValidityPeriod.For. Other dates could identify a person.", nameof(validity));

        var item = EncodeItem(claim.Element, RandomNumberGenerator.GetBytes(RandomSize));
        var mso = MobileSecurityObject.Encode(claim, SHA256.HashData(item), devicePublicKey, validity);
        var issuerAuth = await CoseSign1.CreateAsync(issuer.Key, StrictCbor.Embed(mso), detached: false, issuer.CertificateDer, ct).ConfigureAwait(false);

        var namespaces = StrictCbor.Writer();
        namespaces.WriteStartMap(1);
        namespaces.WriteTextString(claim.Namespace);
        namespaces.WriteStartArray(1);
        namespaces.WriteEncodedValue(item);
        namespaces.WriteEndArray();
        namespaces.WriteEndMap();
        return Encode(namespaces.Encode(), issuerAuth);
    }

    /// <summary>The two parts exactly as received, always in the same order, and nothing else. No signature covers the order, so an issuer could use it to mark a user.</summary>
    internal byte[] EncodeForSite() => Encode(_receivedNamespaces.Span, _receivedIssuerAuth.Span);

    private static byte[] Encode(ReadOnlySpan<byte> namespaces, ReadOnlySpan<byte> issuerAuth)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(2);
        writer.WriteTextString("nameSpaces");
        writer.WriteEncodedValue(namespaces);
        writer.WriteTextString("issuerAuth");
        writer.WriteEncodedValue(issuerAuth);
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>Checks the issuer signature and every digest over the received bytes. Does not check trust or dates.</summary>
    public bool VerifyIssuer()
    {
        if (_mso.HashAlgorithm != MobileSecurityObject.FixedHash) return false;
        for (var i = 0; i < _items.Count; i++)
        {
            var isSigned = _mso.Digests.TryGetValue((_items[i].Namespace, _items[i].DigestId), out var digest)
                && SHA256.HashData(_receivedItems[i].Span).AsSpan().SequenceEqual(digest);
            if (!isSigned) return false;
        }

        try
        {
            return _issuerAuth.Verify(Certificates.Read(CertificateDer).PublicKey, _payload);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <exception cref="ProfileViolationException"></exception>
    public MdocClaim RequireProfile()
    {
        if (_unknown.Count > 0) throw new ProfileViolationException(ProfileViolation.UnknownField, _unknown[0]);

        // Namespaces are counted too, because an empty one adds no item or digest.
        Require(_namespaceCount == 1 && _items.Count == 1, ProfileViolation.NotOneClaim, "nameSpaces");
        Require(_mso.DigestNamespaceCount == 1 && _mso.Digests.Count == 1, ProfileViolation.NotOneClaim, "mso.valueDigests");

        var item = _items[0];
        RequireFixed(item.DigestId == 0, "digestID");
        RequireFixed(_mso.Digests.Keys.Single().DigestId == 0, "mso.valueDigests");
        RequireFixed(item.Random.Length == RandomSize, "random");
        RequireFixed(_mso.Version == MobileSecurityObject.FixedVersion, "mso.version");
        RequireFixed(_mso.HashAlgorithm == MobileSecurityObject.FixedHash, "mso.digestAlgorithm");
        RequireFixed(_issuerAuth.Algorithm == CoseSign1.MlDsa65, "issuerAuth.protected.1");
        RequireFixed(_mso.DeviceKeyType == MobileSecurityObject.KeyType, "mso.deviceKeyInfo.deviceKey.1");
        RequireFixed(_mso.DeviceKeyAlgorithm == CoseSign1.MlDsa65, "mso.deviceKeyInfo.deviceKey.3");

        Require(item.Value is true, ProfileViolation.ValueNotTrue, "elementValue");
        Require(Validity.IsWeekly(), ProfileViolation.DatesNotWeekly, "mso.validityInfo");

        // One credential has one encoding, so that nothing can be told from how it is written, such as the order of its fields.
        var claim = new MdocClaim(DocType, item.Namespace, item.Element);
        RequireEncoding(_receivedItems[0].Span, EncodeItem(item.Element, item.Random), "item");
        RequireEncoding(_payload, StrictCbor.Embed(MobileSecurityObject.Encode(claim, _mso.Digests.Values.Single(), DevicePublicKey, Validity)), "mso");
        return claim;
    }

    internal static void RequireFixed(bool condition, string field) => Require(condition, ProfileViolation.WrongFixedValue, field);

    private static void RequireEncoding(ReadOnlySpan<byte> received, ReadOnlySpan<byte> expected, string field) =>
        Require(received.SequenceEqual(expected), ProfileViolation.WrongEncoding, field);

    private static void Require(bool condition, ProfileViolation reason, string field)
    {
        if (!condition) throw new ProfileViolationException(reason, field);
    }

    private static byte[] EncodeItem(string element, byte[] random)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartMap(4);
        writer.WriteTextString("digestID");
        writer.WriteInt32(0);
        writer.WriteTextString("random");
        writer.WriteByteString(random);
        writer.WriteTextString("elementIdentifier");
        writer.WriteTextString(element);
        writer.WriteTextString("elementValue");
        writer.WriteBoolean(true);
        writer.WriteEndMap();
        return StrictCbor.Embed(writer.Encode());
    }

    /// <returns>The number of namespaces.</returns>
    private int ReadNamespaces(CborReader reader)
    {
        var count = 0;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            var name = reader.ReadTextString();
            count++;
            reader.ReadStartArray();
            while (reader.PeekState() != CborReaderState.EndArray) ReadItem(name, reader.ReadEncodedValue());
            reader.ReadEndArray();
        }
        return count;
    }

    private void ReadItem(string name, ReadOnlyMemory<byte> received)
    {
        var fields = new CborFields(StrictCbor.ReadEmbedded(new CborReader(received, CborConformanceMode.Strict)), "item");
        _receivedItems.Add(received);
        _items.Add(new MdocItem(
            name,
            MobileSecurityObject.ReadDigestId(fields.Take("digestID")),
            fields.Take("random").ReadByteString(),
            fields.Take("elementIdentifier").ReadTextString(),
            ReadValue(fields.TakeEncoded("elementValue"))));
        fields.ReportRest(_unknown);
    }

    private static object? ReadValue(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Strict);
        switch (reader.PeekState())
        {
            case CborReaderState.Boolean: return reader.ReadBoolean();
            case CborReaderState.TextString: return reader.ReadTextString();
            case CborReaderState.ByteString: return reader.ReadByteString();
            case CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger: return reader.ReadInt64();
            case CborReaderState.Null: return null;
            default: return encoded;
        }
    }
}
