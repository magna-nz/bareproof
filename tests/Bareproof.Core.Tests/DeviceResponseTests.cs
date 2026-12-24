using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.Cbor;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class DeviceResponseTests
{
    private static readonly byte[] Transcript = ResponseBuilder.Transcript;
    private static readonly byte[] Credential = new CredentialBuilder().Build();

    [Fact]
    public async Task A_new_response_can_be_read_and_checked()
    {
        var bytes = await DeviceResponse.CreateAsync(Credential, Device, Transcript);
        var response = DeviceResponse.Parse(bytes);
        Assert.Equal("eu.europa.ec.av.1", response.DocType);
        Assert.Equal(Device.PublicKey, response.IssuerSigned.DevicePublicKey);
        Assert.True(response.IssuerSigned.VerifyIssuer());
        Assert.True(response.VerifyDevice(Transcript));
        Assert.Equal(MdocClaim.AgeOver18, response.RequireProfile());
        Assert.True(bytes.AsSpan().IndexOf(Credential) > 0); // The credential is passed on byte for byte.
    }

    /// <summary>No signature covers these, so an issuer could use them to mark some users.</summary>
    [Fact]
    public async Task What_the_issuer_wrote_around_the_signed_parts_never_reaches_a_site()
    {
        var swapped = new CredentialBuilder { IsOuterReversed = true }.Build();
        var extra = new CredentialBuilder { IsOuterReversed = true };
        extra.Top.Set("mark", Int(1));
        Assert.NotEqual(Credential, swapped);
        foreach (var credential in new[] { swapped, extra.Build() })
        {
            var sent = await DeviceResponse.CreateAsync(credential, Device, Transcript);
            var order = new[] { "issuerSigned", "nameSpaces", "issuerAuth", "deviceSigned" }.Select(name => sent.AsSpan().IndexOf(Ascii(name))).ToArray();
            Assert.Equal(order.Order(), order);
            Assert.Equal(-1, sent.AsSpan().IndexOf(Ascii("mark")));

            var response = DeviceResponse.Parse(sent);
            Assert.True(response.IssuerSigned.VerifyIssuer() && response.VerifyDevice(Transcript));
            Assert.Equal(MdocClaim.AgeOver18, response.RequireProfile());
        }
        Assert.Equal(MdocClaim.AgeOver18, IssuerSigned.Parse(swapped).RequireProfile()); // Still accepted, because Multipaz sends this order.
    }

    /// <summary>The published transcript in a DeviceAuthentication written out by hand.</summary>
    [Fact]
    public async Task Signs_and_writes_exactly_the_bytes_in_the_contract()
    {
        var transcript = Hex("83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac");
        var type = Ascii("eu.europa.ec.av.1");
        var key = new RecordingKey(Device);
        var actual = await DeviceResponse.CreateAsync(Credential, key, transcript);

        var authentication = Concat(Hex("84 74"), Ascii("DeviceAuthentication"), transcript, Hex("71"), type, Hex("d8 18 41 a0"));
        var signedBytes = Concat(Hex("84 6a"), Ascii("Signature1"), Hex("44 a1 01 38 30 40 58 68 d8 18 58 64"), authentication);
        Assert.Equal(Convert.ToHexString(signedBytes), Convert.ToHexString(key.Message!));

        var expected = Concat(Hex("a3"),
            Hex("67"), Ascii("version"), Hex("63"), Ascii("1.0"),
            Hex("66"), Ascii("status"), Hex("00"),
            Hex("69"), Ascii("documents"), Hex("81 a3"),
            Hex("67"), Ascii("docType"), Hex("71"), type,
            Hex("6c"), Ascii("issuerSigned"), Credential,
            Hex("6c"), Ascii("deviceSigned"), Hex("a2"),
            Hex("6a"), Ascii("nameSpaces"), Hex("d8 18 41 a0"),
            Hex("6a"), Ascii("deviceAuth"), Hex("a1 6f"), Ascii("deviceSignature"), Hex("84 44 a1 01 38 30 a0 f6 59 0ced"), actual[^3309..]);
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(actual));
        Assert.True(DeviceResponse.Parse(expected).VerifyDevice(transcript));
    }

    [Fact]
    public void Works_for_one_session_only()
    {
        var response = DeviceResponse.Parse(new ResponseBuilder().Build());
        Assert.True(response.VerifyDevice(Transcript));
        Assert.False(response.VerifyDevice(SessionTranscript.ForRedirect("x509_san_dns:shop.example", "other", null, "https://shop.example/response")));
        Assert.False(response.VerifyDevice(SessionTranscript.ForRedirect("x509_san_dns:evil.example", "nonce", null, "https://shop.example/response")));
        Assert.False(response.VerifyDevice(SessionTranscript.ForRedirect("x509_san_dns:shop.example", "nonce", null, "https://evil.example/response")));
        for (var i = 0; i < Transcript.Length; i++) Assert.False(response.VerifyDevice(Flip(Transcript, i)));
    }

    [Fact]
    public async Task A_bad_transcript_is_false_when_checking_and_refused_when_signing()
    {
        var response = DeviceResponse.Parse(new ResponseBuilder().Build());
        foreach (var bad in new[] { null!, [], [0xff], [0x18, 0x01], [.. Transcript, 0], Transcript[..^1], new byte[70_000] })
        {
            Assert.False(response.VerifyDevice(bad));
            await Assert.ThrowsAsync<MalformedMdocException>(() => DeviceResponse.CreateAsync(Credential, Device, bad));
        }
    }

    [Fact]
    public async Task Another_devices_signature_is_refused()
    {
        var response = DeviceResponse.Parse(await DeviceResponse.CreateAsync(Credential, Site, Transcript));
        Assert.True(response.IssuerSigned.VerifyIssuer());
        Assert.False(response.VerifyDevice(Transcript));
    }

    [Fact]
    public async Task Refuses_to_present_a_malformed_credential() =>
        await Assert.ThrowsAsync<MalformedMdocException>(() => DeviceResponse.CreateAsync(Credential.AsMemory(1), Device, Transcript));

    [Fact]
    public void The_outer_document_type_is_signed_by_the_device_but_reported_separately()
    {
        var builder = new ResponseBuilder { SignedDocType = "other" };
        builder.Document.Set("docType", Text("other"));
        var response = DeviceResponse.Parse(builder.Build());
        Assert.Equal(("other", "eu.europa.ec.av.1"), (response.DocType, response.IssuerSigned.DocType));
        Assert.True(response.VerifyDevice(Transcript));

        builder.SignedDocType = "eu.europa.ec.av.1";
        Assert.False(DeviceResponse.Parse(builder.Build()).VerifyDevice(Transcript));
    }

    [Fact]
    public async Task Changing_the_buffer_after_parsing_has_no_effect()
    {
        var buffer = await DeviceResponse.CreateAsync(Credential, Device, Transcript);
        var response = DeviceResponse.Parse(buffer);
        Array.Clear(buffer);
        Assert.True(response.VerifyDevice(Transcript));
        Assert.True(response.IssuerSigned.VerifyIssuer());
    }

    private static void AssertRefused(ProfileViolation reason, string field, Action<ResponseBuilder> change)
    {
        Assert.Equal(MdocClaim.AgeOver18, DeviceResponse.Parse(new ResponseBuilder().Build()).RequireProfile()); // The control.
        var builder = new ResponseBuilder();
        change(builder);
        var error = Assert.Throws<ProfileViolationException>(() => DeviceResponse.Parse(builder.Build()).RequireProfile());
        Assert.Equal((reason, $"{reason}: {field}"), (error.Reason, error.Message));
    }

    private static void AssertUnknown(string field, Action<ResponseBuilder> change)
    {
        AssertRefused(ProfileViolation.UnknownField, field, change);
        var builder = new ResponseBuilder();
        change(builder);
        Assert.True(DeviceResponse.Parse(builder.Build()).VerifyDevice(Transcript));
    }

    [Fact] public void Unknown_response_field() => AssertUnknown("deviceResponse.documentErrors", b => b.Top.Set("documentErrors", Cbor.List()));
    [Fact] public void Unknown_document_field() => AssertUnknown("document.errors", b => b.Document.Set("errors", Map()));
    [Fact] public void Unknown_device_signed_field() => AssertUnknown("document.deviceSigned.tag", b => b.DeviceSigned.Set("tag", Int(1)));
    [Fact] public void Unknown_device_auth_field() => AssertUnknown("document.deviceSigned.deviceAuth.deviceMac", b => b.DeviceAuth.Set("deviceMac", Int(1)));
    [Fact] public void Unknown_device_claim() => AssertUnknown("document.deviceSigned.nameSpaces.tag", b => b.DeviceNamespaces.Set("tag", Map()));
    [Fact] public void Unknown_protected_header() => AssertUnknown("deviceSignature.protected.4", b => b.ProtectedHeaders.Set(4, Bytes([1])));
    [Fact] public void Unknown_unprotected_header() => AssertUnknown("deviceSignature.unprotected.33", b => b.UnprotectedHeaders.Set(33, Bytes([1])));
    [Fact] public void Wrong_version() => AssertRefused(ProfileViolation.WrongFixedValue, "deviceResponse.version", b => b.Top.Set("version", Text("1.1")));
    [Fact] public void Wrong_status() => AssertRefused(ProfileViolation.WrongFixedValue, "deviceResponse.status", b => b.Top.Set("status", Int(10)));
    [Fact] public void Wrong_algorithm() => AssertRefused(ProfileViolation.WrongFixedValue, "deviceSignature.protected.1", b => b.ProtectedHeaders.Set(1, Int(-7)));

    [Fact]
    public void Another_device_algorithm_does_not_verify()
    {
        var builder = new ResponseBuilder();
        builder.ProtectedHeaders.Set(1, Int(-48));
        Assert.False(DeviceResponse.Parse(builder.Build()).VerifyDevice(Transcript));
    }

    [Fact]
    public void Must_have_exactly_one_document_and_a_detached_payload()
    {
        var good = new ResponseBuilder();
        DeviceResponse.Parse(good.Build());
        var document = good.Document.Encode();

        foreach (var documents in new[] { Cbor.List(), Cbor.List(document, document) })
        {
            var builder = new ResponseBuilder();
            builder.Top.Set("documents", documents);
            Assert.Throws<MalformedMdocException>(() => DeviceResponse.Parse(builder.Build()));
        }
        Assert.Throws<MalformedMdocException>(() => DeviceResponse.Parse(new ResponseBuilder { Payload = Bytes([]) }.Build()));
    }
}
