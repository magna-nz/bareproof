using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Mdoc;

namespace Bareproof.Interop;

/// <summary>Writes a credential and a proof made by our .NET code, for the Multipaz harness to check.</summary>
internal static class WriteCase
{
    public static async Task RunAsync(string folder)
    {
        var dir = Directory.CreateDirectory(folder).FullName;
        var now = DateTimeOffset.UtcNow;
        var claim = MdocClaim.AgeOver18;
        var validity = ValidityPeriod.For(now, lifetimeWeeks: 2);

        var issuerKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var certificate = await Certificates.CreateIssuerAsync(issuerKey, "Interop test issuer", validity.ValidFrom, validity.ValidUntil.AddDays(30));
        var deviceKey = new SoftwareSigningKey(MlDsa.GenerateSeed());
        var credential = await IssuerSigned.CreateAsync(new CertifiedKey(issuerKey, certificate), claim, deviceKey.PublicKey, validity);

        const string clientId = "x509_san_dns:shop.example", nonce = "interop-nonce-0123456789", responseUri = "https://shop.example/bareproof/response";
        var transcript = SessionTranscript.ForRedirect(clientId, nonce, null, responseUri);

        Write("issuer-signed.cbor", credential);
        Write("device-response.cbor", await DeviceResponse.CreateAsync(credential, deviceKey, transcript));
        Write("issuer-cert.der", certificate);
        Write("device-public.bin", deviceKey.PublicKey);
        Write("session-transcript.cbor", transcript);
        Write("case.json", JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string>
        {
            ["docType"] = claim.DocType, ["namespace"] = claim.Namespace, ["element"] = claim.Element,
            ["signed"] = Date(validity.Signed), ["validFrom"] = Date(validity.ValidFrom), ["validUntil"] = Date(validity.ValidUntil),
            ["client_id"] = clientId, ["nonce"] = nonce, ["response_uri"] = responseUri, ["verifyAt"] = Date(now),
        }));

        void Write(string name, byte[] bytes) => File.WriteAllBytes(Path.Combine(dir, name), bytes);
        static string Date(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
    }
}
