using System.Formats.Cbor;

namespace Bareproof.Core.Mdoc;

/// <summary>A credential shown to a site, signed by the wallet's one-time key.</summary>
public sealed class DeviceResponse
{
    private const string FixedVersion = "1.0";
    private static readonly byte[] EmptyMap = [0xa0];

    private readonly string _version;
    private readonly long _status;
    private readonly ReadOnlyMemory<byte> _deviceNamespaces; // 24({}) as received
    private readonly CoseSign1 _deviceSignature;
    private readonly List<string> _unknown = [];

    private DeviceResponse(ReadOnlyMemory<byte> cbor)
    {
        var fields = new CborFields(cbor, "deviceResponse");
        _version = fields.Take("version").ReadTextString();
        _status = fields.Take("status").ReadInt64();

        var documents = fields.Take("documents");
        if (documents.ReadStartArray() != 1) throw new MalformedMdocException("Expected exactly one document.");
        var document = new CborFields(documents, "document");
        DocType = document.Take("docType").ReadTextString();
        IssuerSigned = new IssuerSigned(document.TakeEncoded("issuerSigned"));

        var deviceSigned = document.TakeMap("deviceSigned");
        _deviceNamespaces = deviceSigned.TakeEncoded("nameSpaces");
        var signedByDevice = new CborFields(
            StrictCbor.ReadEmbedded(new CborReader(_deviceNamespaces, CborConformanceMode.Strict)), "document.deviceSigned.nameSpaces");
        var deviceAuth = deviceSigned.TakeMap("deviceAuth");
        _deviceSignature = new CoseSign1(deviceAuth.Take("deviceSignature"), "deviceSignature", hasCertificate: false, _unknown);
        if (_deviceSignature.Payload is not null) throw new MalformedMdocException("The device signature's payload must be null.");

        foreach (var map in new[] { fields, document, deviceSigned, signedByDevice, deviceAuth }) map.ReportRest(_unknown);
    }

    /// <summary>The docType outside the signed part. Compare it with <c>IssuerSigned.DocType</c>.</summary>
    public string DocType { get; }
    public IssuerSigned IssuerSigned { get; }

    /// <exception cref="MalformedMdocException"></exception>
    public static DeviceResponse Parse(ReadOnlyMemory<byte> cbor) => StrictCbor.Parse(cbor, bytes => new DeviceResponse(bytes));

    /// <summary>
    /// For wallets. Writes the credential's two parts in a fixed order and leaves out anything beside them, whatever the issuer sent, so that a site cannot
    /// see a mark the issuer left there.
    /// </summary>
    /// <exception cref="MalformedMdocException">The credential or the transcript is malformed.</exception>
    public static async Task<byte[]> CreateAsync(ReadOnlyMemory<byte> issuerSigned, ISigningKey deviceKey, byte[] sessionTranscript, CancellationToken ct = default)
    {
        var credential = IssuerSigned.Parse(issuerSigned);
        var docType = credential.DocType;
        var deviceNamespaces = StrictCbor.Embed(EmptyMap);
        var signedBytes = StrictCbor.Parse(sessionTranscript, transcript => DeviceAuthentication(transcript, docType, deviceNamespaces));
        var signature = await CoseSign1.CreateAsync(deviceKey, signedBytes, detached: true, certificateDer: null, ct).ConfigureAwait(false);

        var writer = StrictCbor.Writer();
        writer.WriteStartMap(3);
        writer.WriteTextString("version");
        writer.WriteTextString(FixedVersion);
        writer.WriteTextString("status");
        writer.WriteInt32(0);
        writer.WriteTextString("documents");
        writer.WriteStartArray(1);

        writer.WriteStartMap(3);
        writer.WriteTextString("docType");
        writer.WriteTextString(docType);
        writer.WriteTextString("issuerSigned");
        writer.WriteEncodedValue(credential.EncodeForSite());
        writer.WriteTextString("deviceSigned");
        writer.WriteStartMap(2);
        writer.WriteTextString("nameSpaces");
        writer.WriteEncodedValue(deviceNamespaces);
        writer.WriteTextString("deviceAuth");
        writer.WriteStartMap(1);
        writer.WriteTextString("deviceSignature");
        writer.WriteEncodedValue(signature);
        writer.WriteEndMap();
        writer.WriteEndMap();
        writer.WriteEndMap();

        writer.WriteEndArray();
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>Checks the device signature over the received bytes, for this session only.</summary>
    public bool VerifyDevice(byte[] sessionTranscript)
    {
        try
        {
            var signedBytes = StrictCbor.Parse(sessionTranscript, transcript => DeviceAuthentication(transcript, DocType, _deviceNamespaces));
            return _deviceSignature.Verify(IssuerSigned.DevicePublicKey, signedBytes);
        }
        catch (MalformedMdocException)
        {
            return false;
        }
    }

    /// <summary>Also covers <see cref="IssuerSigned"/>.</summary>
    /// <exception cref="ProfileViolationException"></exception>
    public MdocClaim RequireProfile()
    {
        if (_unknown.Count > 0) throw new ProfileViolationException(ProfileViolation.UnknownField, _unknown[0]);
        IssuerSigned.RequireFixed(_version == FixedVersion, "deviceResponse.version");
        IssuerSigned.RequireFixed(_status == 0, "deviceResponse.status");
        IssuerSigned.RequireFixed(_deviceSignature.Algorithm == CoseSign1.MlDsa65, "deviceSignature.protected.1");
        return IssuerSigned.RequireProfile();
    }

    /// <summary>Encodes <c>24(DeviceAuthentication)</c>, which the device signs.</summary>
    private static byte[] DeviceAuthentication(ReadOnlyMemory<byte> sessionTranscript, string docType, ReadOnlyMemory<byte> deviceNamespaces)
    {
        StrictCbor.Open(sessionTranscript);
        var writer = StrictCbor.Writer();
        writer.WriteStartArray(4);
        writer.WriteTextString("DeviceAuthentication");
        writer.WriteEncodedValue(sessionTranscript.Span);
        writer.WriteTextString(docType);
        writer.WriteEncodedValue(deviceNamespaces.Span);
        writer.WriteEndArray();
        return StrictCbor.Embed(writer.Encode());
    }
}
