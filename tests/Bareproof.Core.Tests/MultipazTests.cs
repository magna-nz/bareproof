using System.Text.Json;
using Bareproof.Core.Crypto;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

/// <summary>Reads a credential and a response that the Multipaz wallet library made.</summary>
public class MultipazTests
{
    private static readonly JsonElement Case = JsonDocument.Parse(Vector("multipaz/case.json")).RootElement;
    private static string Text(string name) => Case.GetProperty(name).GetString()!;

    private static void AssertCredential(IssuerSigned credential)
    {
        Assert.Empty(credential.UnknownFields);
        Assert.True(credential.VerifyIssuer());
        Assert.Equal(new MdocClaim(Text("docType"), Text("namespace"), Text("element")), credential.RequireProfile());
        Assert.Equal(Vector("multipaz/device-public.bin"), credential.DevicePublicKey);
        Assert.Equal(Vector("multipaz/issuer-cert.der"), credential.CertificateDer);
        Assert.Equal(
            (Case.GetProperty("signed").GetDateTimeOffset(), Case.GetProperty("validFrom").GetDateTimeOffset(), Case.GetProperty("validUntil").GetDateTimeOffset()),
            (credential.Validity.Signed, credential.Validity.ValidFrom, credential.Validity.ValidUntil));
        Assert.True(credential.Validity.IsExpectedAt(Case.GetProperty("verifyAt").GetDateTimeOffset(), 2));
    }

    [Fact]
    public void Reads_its_credential() => AssertCredential(IssuerSigned.Parse(Vector("multipaz/issuer-signed.cbor")));

    [Fact]
    public void Reads_its_certificate() => Assert.Null(Certificates.Read(Vector("multipaz/issuer-cert.der")).Host);

    [Fact]
    public void Reads_its_response_and_agrees_on_the_transcript()
    {
        var transcript = SessionTranscript.ForRedirect(Text("client_id"), Text("nonce"), null, Text("response_uri"));
        Assert.Equal(Vector("multipaz/session-transcript.cbor"), transcript);

        var response = DeviceResponse.Parse(Vector("multipaz/device-response.cbor"));
        AssertCredential(response.IssuerSigned);
        Assert.Equal(Text("docType"), response.DocType);
        Assert.True(response.VerifyDevice(transcript));
        Assert.Equal(MdocClaim.AgeOver18, response.RequireProfile());

        Assert.False(response.VerifyDevice(SessionTranscript.ForRedirect(Text("client_id"), "other", null, Text("response_uri"))));
    }

    /// <summary>The other direction. Set BAREPROOF_MULTIPAZ_OUT to an existing folder to write the files the harness reads.</summary>
    [Fact]
    public async Task Makes_the_same_case_for_multipaz_to_read()
    {
        var transcript = Vector("multipaz/session-transcript.cbor");
        var validity = ValidityPeriod.For(Case.GetProperty("verifyAt").GetDateTimeOffset(), 2);
        var credential = await IssuerSigned.CreateAsync(CertifiedIssuer, MdocClaim.AgeOver18, Device.PublicKey, validity);
        var response = await DeviceResponse.CreateAsync(credential, Device, transcript);
        Assert.True(DeviceResponse.Parse(response).VerifyDevice(transcript));

        if (Environment.GetEnvironmentVariable("BAREPROOF_MULTIPAZ_OUT") is not { } folder) return;
        void Write(string name, byte[] data) => File.WriteAllBytes(Path.Combine(folder, name), data);
        Write("issuer-signed.cbor", credential);
        Write("device-response.cbor", response);
        Write("issuer-cert.der", IssuerCertificate);
        Write("device-public.bin", Device.PublicKey);
        Write("session-transcript.cbor", transcript);
        Write("case.json", Vector("multipaz/case.json"));
    }
}
