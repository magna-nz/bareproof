using System.Security.Cryptography;
using Bareproof.Core.Crypto;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.Cbor;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class IssuerSignedTests
{
    private static readonly ValidityPeriod Dates = ValidityPeriod.For(Now, 2);

    private static Task<byte[]> Create(MdocClaim? claim = null) =>
        IssuerSigned.CreateAsync(CertifiedIssuer, claim ?? MdocClaim.AgeOver18, Device.PublicKey, Dates);

    [Fact]
    public async Task A_new_credential_can_be_read_and_checked()
    {
        var credential = IssuerSigned.Parse(await Create());

        Assert.Equal("eu.europa.ec.av.1", credential.DocType);
        Assert.Equal(Device.PublicKey, credential.DevicePublicKey);
        Assert.Equal(Dates, credential.Validity);
        Assert.Equal(IssuerCertificate, credential.CertificateDer);
        Assert.Empty(credential.UnknownFields);
        var item = Assert.Single(credential.Items);
        Assert.Equal(("eu.europa.ec.av.1", 0L, 32, "age_over_18", (object)true), (item.Namespace, item.DigestId, item.Random.Length, item.Element, item.Value));
        Assert.True(credential.VerifyIssuer());
        Assert.Equal(MdocClaim.AgeOver18, credential.RequireProfile());
    }

    [Fact]
    public async Task Other_claims_keep_their_own_names()
    {
        var claim = new MdocClaim("org.example.library", "org.example.ns", "mitglied_für_immer");
        var credential = IssuerSigned.Parse(await Create(claim));
        Assert.True(credential.VerifyIssuer());
        Assert.Equal(claim, credential.RequireProfile());
    }

    /// <summary>Every byte is written out from the contract. Only the four random or generated parts are copied in.</summary>
    [Fact]
    public async Task Writes_exactly_the_bytes_in_the_contract()
    {
        var key = new RecordingKey(Issuer);
        var actual = await IssuerSigned.CreateAsync(new CertifiedKey(key, IssuerCertificate), MdocClaim.AgeOver18, Device.PublicKey, Dates);
        var random = IssuerSigned.Parse(actual).Items[0].Random;
        var signature = actual[^3309..];
        var type = Ascii("eu.europa.ec.av.1");
        var monday = Concat(Hex("c0 74"), Ascii("2026-12-21T00:00:00Z"));

        var item = Concat(Hex("d8 18 58 60 a4"),
            Hex("68"), Ascii("digestID"), Hex("00"),
            Hex("66"), Ascii("random"), Hex("58 20"), random,
            Hex("71"), Ascii("elementIdentifier"), Hex("6b"), Ascii("age_over_18"),
            Hex("6c"), Ascii("elementValue"), Hex("f5"));
        var mso = Concat(Hex("a6"),
            Hex("67"), Ascii("version"), Hex("63"), Ascii("1.0"),
            Hex("6f"), Ascii("digestAlgorithm"), Hex("67"), Ascii("SHA-256"),
            Hex("67"), Ascii("docType"), Hex("71"), type,
            Hex("6c"), Ascii("valueDigests"), Hex("a1 71"), type, Hex("a1 00 58 20"), SHA256.HashData(item),
            Hex("6d"), Ascii("deviceKeyInfo"), Hex("a1 69"), Ascii("deviceKey"), Hex("a3 01 07 03 38 30 20 59 07a0"), Device.PublicKey,
            Hex("6c"), Ascii("validityInfo"), Hex("a3"),
            Hex("66"), Ascii("signed"), monday,
            Hex("69"), Ascii("validFrom"), monday,
            Hex("6a"), Ascii("validUntil"), Hex("c0 74"), Ascii("2027-01-11T00:00:00Z"));
        var payload = Concat(Hex("d8 18 59"), Size(mso), mso);
        var expected = Concat(Hex("a2"),
            Hex("6a"), Ascii("nameSpaces"), Hex("a1 71"), type, Hex("81"), item,
            Hex("6a"), Ascii("issuerAuth"), Hex("84"),
            Hex("44 a1 01 38 30"),
            Hex("a1 18 21 59"), Size(IssuerCertificate), IssuerCertificate,
            Hex("59"), Size(payload), payload,
            Hex("59 0ced"), signature);
        var signedBytes = Concat(Hex("84 6a"), Ascii("Signature1"), Hex("44 a1 01 38 30 40 59"), Size(payload), payload);

        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(actual));
        Assert.Equal(Convert.ToHexString(signedBytes), Convert.ToHexString(key.Message!));

        // The parser agrees with the hand-written bytes too, with a signature made over them directly.
        var handmade = Concat(expected[..^3309], MlDsa.Sign(IssuerSeed, signedBytes));
        var parsed = IssuerSigned.Parse(handmade);
        Assert.True(parsed.VerifyIssuer());
        Assert.Equal(MdocClaim.AgeOver18, parsed.RequireProfile());

        static byte[] Size(byte[] data) => [(byte)(data.Length >> 8), (byte)data.Length];
    }

    [Fact]
    public async Task Random_values_and_signatures_differ_each_time()
    {
        var first = IssuerSigned.Parse(await Create());
        var second = IssuerSigned.Parse(await Create());
        Assert.NotEqual(first.Items[0].Random, second.Items[0].Random);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1951)]
    [InlineData(1953)]
    public async Task Refuses_to_issue_to_a_key_of_the_wrong_size(int size) =>
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateAsync(CertifiedIssuer, MdocClaim.AgeOver18, new byte[size], Dates));

    [Fact]
    public async Task Refuses_to_issue_dates_that_could_identify_a_person()
    {
        var odd = Dates with { ValidUntil = Dates.ValidUntil.AddSeconds(1) };
        await Assert.ThrowsAsync<ArgumentException>(() => IssuerSigned.CreateAsync(CertifiedIssuer, MdocClaim.AgeOver18, Device.PublicKey, odd));
    }

    [Fact]
    public void Checks_the_received_bytes_and_not_a_new_encoding()
    {
        // The same fields in another order, and with one we do not know. Encoding them our way would give other bytes.
        var builder = new CredentialBuilder();
        var random = Bytes(Seed(7));
        var item = Map((Text("elementValue"), True), (Text("x"), Int(1)), (Text("random"), random), (Text("elementIdentifier"), Text("age_over_18")), (Text("digestID"), Int(0)));
        builder.NameSpaces = Map((Text(CredentialBuilder.Type), Cbor.List(Embedded(item))));
        builder.ValueDigests = Map((Text(CredentialBuilder.Type), Map((Int(0), Bytes(SHA256.HashData(Embedded(item)))))));
        builder.ProtectedHeaders.Set(4, Bytes([1]));
        builder.Mso.Set("status", Int(1));

        var credential = IssuerSigned.Parse(builder.Build());
        Assert.True(credential.VerifyIssuer());
        Assert.Equal(["issuerAuth.protected.4", "item.x", "mso.status"], credential.UnknownFields.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Changing_the_buffer_after_parsing_has_no_effect()
    {
        var buffer = await Create();
        var credential = IssuerSigned.Parse(buffer);
        Array.Clear(buffer);
        Assert.True(credential.VerifyIssuer());
        Assert.Equal(MdocClaim.AgeOver18, credential.RequireProfile());
    }

    [Fact]
    public void Refuses_a_signature_by_another_key()
    {
        Assert.True(IssuerSigned.Parse(new CredentialBuilder().Build()).VerifyIssuer());
        Assert.False(IssuerSigned.Parse(new CredentialBuilder { Seed = DeviceSeed }.Build()).VerifyIssuer());
        Assert.False(IssuerSigned.Parse(new CredentialBuilder { Signature = [] }.Build()).VerifyIssuer());
    }

    [Fact]
    public void Refuses_a_value_that_does_not_match_its_digest()
    {
        var builder = new CredentialBuilder();
        builder.ValueDigests = Map((Text(CredentialBuilder.Type), Map((Int(0), Bytes(SHA256.HashData(builder.EncodedItem))))));
        Assert.True(IssuerSigned.Parse(builder.Build()).VerifyIssuer());

        builder.Item.Set("elementIdentifier", Text("age_over_21"));
        Assert.False(IssuerSigned.Parse(builder.Build()).VerifyIssuer());
    }

    [Fact]
    public void Refuses_an_item_with_no_digest_or_a_digest_elsewhere()
    {
        var digest = Bytes(SHA256.HashData(new CredentialBuilder().EncodedItem));
        bool Verify(byte[] digests) => IssuerSigned.Parse(new CredentialBuilder { ValueDigests = digests }.Build()).VerifyIssuer();

        Assert.True(Verify(Map((Text(CredentialBuilder.Type), Map((Int(0), digest))))));
        Assert.False(Verify(Map()));
        Assert.False(Verify(Map((Text(CredentialBuilder.Type), Map()))));
        Assert.False(Verify(Map((Text(CredentialBuilder.Type), Map((Int(1), digest))))));
        Assert.False(Verify(Map((Text("other"), Map((Int(0), digest))))));
        Assert.False(Verify(Map((Text(CredentialBuilder.Type), Map((Int(0), Bytes([])))))));
    }

    [Fact]
    public void Checks_the_digest_of_every_item()
    {
        CredentialBuilder TwoItems() => new() { MoreItems = { new Fields()
            .Set("digestID", Int(1)).Set("random", Bytes(new byte[16])).Set("elementIdentifier", Text("name")).Set("elementValue", Text("Alex")) } };
        var good = TwoItems();
        Assert.True(IssuerSigned.Parse(good.Build()).VerifyIssuer());

        // Digest 1 belongs to another value.
        var bad = TwoItems();
        bad.ValueDigests = Map((Text(CredentialBuilder.Type), Map((Int(0), Bytes(SHA256.HashData(bad.EncodedItem))), (Int(1), Bytes(new byte[32])))));
        Assert.False(IssuerSigned.Parse(bad.Build()).VerifyIssuer());
    }

    [Fact]
    public void Refuses_to_verify_with_another_algorithm_or_hash()
    {
        var algorithm = new CredentialBuilder();
        algorithm.ProtectedHeaders.Set(1, Int(-48));
        Assert.False(IssuerSigned.Parse(algorithm.Build()).VerifyIssuer());

        var hash = new CredentialBuilder();
        hash.Mso.Set("digestAlgorithm", Text("SHA-512"));
        Assert.False(IssuerSigned.Parse(hash.Build()).VerifyIssuer());
    }

    [Fact]
    public void A_certificate_that_section_4_forbids_is_false_and_not_an_exception()
    {
        // OpenSSL's key has seed 00..1f, so these signatures are right and only the certificate differs.
        byte[] seed = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
        bool Verify(byte[] certificate)
        {
            var builder = new CredentialBuilder { Seed = seed };
            builder.UnprotectedHeaders.Set(33, Bytes(certificate));
            return IssuerSigned.Parse(builder.Build()).VerifyIssuer();
        }

        Assert.True(Verify(Vector("openssl/issuer.der")));
        Assert.False(Verify(Vector("openssl/authority.der")));
        Assert.False(Verify([]));
        Assert.False(Verify([1, 2, 3]));
    }

    public static TheoryData<string, string, object?> Values => new()
    {
        { "f4", "Boolean", false }, { "f5", "Boolean", true }, { "f6", "null", null }, { "6161", "String", "a" },
        { "05", "Int64", 5L }, { "24", "Int64", -5L }, { "1b7fffffffffffffff", "Int64", long.MaxValue }, { "4101", "Byte[]", new byte[] { 1 } },
    };

    [Theory]
    [MemberData(nameof(Values))]
    public void Reads_simple_values_from_other_issuers(string cbor, string type, object? expected)
    {
        var value = ReadValue(cbor);
        Assert.Equal(expected, value);
        Assert.Equal(type, value?.GetType().Name ?? "null");
    }

    [Theory]
    [InlineData("c074323032362d31322d32315430303a30303a30305a")]
    [InlineData("8101")]
    [InlineData("a10102")]
    [InlineData("fb3ff0000000000000")]
    public void Gives_other_values_as_their_encoding(string cbor) =>
        Assert.Equal(cbor, Convert.ToHexStringLower(Assert.IsType<ReadOnlyMemory<byte>>(ReadValue(cbor)).Span));

    [Fact]
    public void Refuses_a_number_too_large_to_represent() =>
        Assert.Throws<MalformedMdocException>(() => ReadValue("1bffffffffffffffff"));

    private static object? ReadValue(string cbor)
    {
        var builder = new CredentialBuilder();
        builder.Item.Set("elementValue", Hex(cbor));
        var credential = IssuerSigned.Parse(builder.Build());
        Assert.True(credential.VerifyIssuer());
        return credential.Items[0].Value;
    }
}
