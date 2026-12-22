using System.Formats.Cbor;
using Bareproof.Core.Crypto;

namespace Bareproof.Core.Mdoc;

/// <summary>A COSE_Sign1 without tag 18: [ protected, unprotected, payload, signature ].</summary>
internal sealed class CoseSign1
{
    public const int MlDsa65 = -49;
    public const int AlgorithmLabel = 1;
    public const int CertificateLabel = 33;

    private readonly byte[] _protected;
    private readonly byte[] _signature;

    /// <param name="unknown">Receives the name of every header that is not in the contract.</param>
    public CoseSign1(CborReader reader, string path, bool hasCertificate, List<string> unknown)
    {
        if (reader.ReadStartArray() != 4) throw new MalformedMdocException($"{path} must have 4 parts.");
        _protected = reader.ReadByteString();
        var unprotectedHeaders = new CborFields(reader, $"{path}.unprotected");
        if (reader.PeekState() == CborReaderState.Null) reader.ReadNull();
        else Payload = reader.ReadByteString();
        _signature = reader.ReadByteString();
        reader.ReadEndArray();

        var protectedHeaders = new CborFields(_protected, $"{path}.protected");
        Algorithm = protectedHeaders.Take(AlgorithmLabel).ReadInt64();
        if (hasCertificate) CertificateDer = unprotectedHeaders.Take(CertificateLabel).ReadByteString();
        protectedHeaders.ReportRest(unknown);
        unprotectedHeaders.ReportRest(unknown);
    }

    public long Algorithm { get; }
    public byte[]? CertificateDer { get; }
    /// <summary>Null when the payload is detached.</summary>
    public byte[]? Payload { get; }

    /// <summary>Checks the signature over the protected header as received.</summary>
    public bool Verify(byte[] publicKey, byte[] payload) =>
        Algorithm == MlDsa65 && MlDsa.Verify(publicKey, SignedBytes(_protected, payload), _signature);

    /// <param name="certificateDer">Null for a device signature.</param>
    public static async Task<byte[]> CreateAsync(ISigningKey key, byte[] payload, bool detached, byte[]? certificateDer, CancellationToken ct)
    {
        var headers = StrictCbor.Writer();
        headers.WriteStartMap(1);
        headers.WriteInt32(AlgorithmLabel);
        headers.WriteInt32(MlDsa65);
        headers.WriteEndMap();
        var protectedBytes = headers.Encode();
        var signature = await key.SignAsync(SignedBytes(protectedBytes, payload), ct).ConfigureAwait(false);

        var writer = StrictCbor.Writer();
        writer.WriteStartArray(4);
        writer.WriteByteString(protectedBytes);
        writer.WriteStartMap(certificateDer is null ? 0 : 1);
        if (certificateDer is not null)
        {
            writer.WriteInt32(CertificateLabel);
            writer.WriteByteString(certificateDer);
        }
        writer.WriteEndMap();
        if (detached) writer.WriteNull();
        else writer.WriteByteString(payload);
        writer.WriteByteString(signature);
        writer.WriteEndArray();
        return writer.Encode();
    }

    internal static byte[] SignedBytes(byte[] protectedBytes, byte[] payload)
    {
        var writer = StrictCbor.Writer();
        writer.WriteStartArray(4);
        writer.WriteTextString("Signature1");
        writer.WriteByteString(protectedBytes);
        writer.WriteByteString([]);
        writer.WriteByteString(payload);
        writer.WriteEndArray();
        return writer.Encode();
    }
}
