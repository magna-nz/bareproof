using System.Security.Cryptography;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.Cbor;

namespace Bareproof.Core.Tests;

/// <summary>
/// Each test changes one thing in a credential and signs it properly. It then parses and verifies, so only the profile
/// check stands in its way.
/// </summary>
public class ProfileTests
{
    private const string Type = CredentialBuilder.Type;

    private static void AssertRefused(ProfileViolation reason, string field, Action<CredentialBuilder> change)
    {
        Assert.Equal(MdocClaim.AgeOver18, IssuerSigned.Parse(new CredentialBuilder().Build()).RequireProfile()); // The control.

        var builder = new CredentialBuilder();
        change(builder);
        var error = Assert.Throws<ProfileViolationException>(() => IssuerSigned.Parse(builder.Build()).RequireProfile());
        Assert.Equal((reason, $"{reason}: {field}"), (error.Reason, error.Message));

        // The same credential inside a response is refused for the same reason.
        var response = new ResponseBuilder();
        change(response.Credential);
        Assert.Equal(reason, Assert.Throws<ProfileViolationException>(() => DeviceResponse.Parse(response.Build()).RequireProfile()).Reason);
    }

    private static void AssertUnknown(string field, Action<CredentialBuilder> change)
    {
        AssertRefused(ProfileViolation.UnknownField, field, change);

        // Still readable, and correctly signed: the field is reported and nothing else is wrong.
        var builder = new CredentialBuilder();
        change(builder);
        var credential = IssuerSigned.Parse(builder.Build());
        Assert.Equal([field], credential.UnknownFields);
        Assert.True(credential.VerifyIssuer());
    }

    [Fact] public void Unknown_mso_status() => AssertUnknown("mso.status", b => b.Mso.Set("status", Map((Text("idx"), Int(12345)))));
    [Fact] public void Unknown_expected_update() => AssertUnknown("mso.validityInfo.expectedUpdate", b => b.Validity.Set("expectedUpdate", Date("2027-01-04T00:00:00Z")));
    [Fact] public void Unknown_key_info() => AssertUnknown("mso.deviceKeyInfo.keyInfo", b => b.KeyInfo.Set("keyInfo", Map((Int(1), Int(12345)))));
    [Fact] public void Unknown_key_authorizations() => AssertUnknown("mso.deviceKeyInfo.keyAuthorizations", b => b.KeyInfo.Set("keyAuthorizations", Map()));
    [Fact] public void Unknown_protected_header() => AssertUnknown("issuerAuth.protected.4", b => b.ProtectedHeaders.Set(4, Bytes([1])));
    [Fact] public void Unknown_unprotected_header() => AssertUnknown("issuerAuth.unprotected.4", b => b.UnprotectedHeaders.Set(4, Bytes([1])));
    [Fact] public void Unknown_text_header() => AssertUnknown("issuerAuth.unprotected.tag", b => b.UnprotectedHeaders.Set("tag", Int(1)));
    [Fact] public void Unknown_device_key_label() => AssertUnknown("mso.deviceKeyInfo.deviceKey.2", b => b.DeviceKey.Set(2, Bytes([1])));
    [Fact] public void Unknown_item_field() => AssertUnknown("item.tag", b => b.Item.Set("tag", Int(1)));
    [Fact] public void Unknown_mso_field() => AssertUnknown("mso.tag", b => b.Mso.Set("tag", Int(1)));
    [Fact] public void Unknown_top_level_field() => AssertUnknown("issuerSigned.tag", b => b.Top.Set("tag", Int(1)));
    [Fact] public void Unknown_large_label() => AssertUnknown("mso.0x1BFFFFFFFFFFFFFFFF", b => b.Mso.Set(Hex("1bffffffffffffffff"), Int(1)));
    [Fact] public void Unknown_byte_string_label() => AssertUnknown("mso.0x4101", b => b.Mso.Set(Hex("4101"), Int(1)));

    [Fact]
    public void Labels_are_named_the_same_in_every_language()
    {
        var before = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = new("sv-SE"); // Writes negative numbers with another minus sign.
            Unknown_negative_label();
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = before; }
    }

    [Fact] public void Unknown_negative_label() => AssertUnknown("mso.deviceKeyInfo.deviceKey.-2", b => b.DeviceKey.Set(-2, Bytes([1])));

    // The label is the text "3", which must not be taken for the number 3 or hidden by it.
    [Fact] public void Text_that_looks_like_a_label() => AssertUnknown("mso.deviceKeyInfo.deviceKey.3", b => b.DeviceKey.Set("3", Int(1)));

    [Fact]
    public void No_claims() => AssertRefused(ProfileViolation.NotOneClaim, "nameSpaces", b =>
    {
        b.NameSpaces = Map();
        b.ValueDigests = Map();
    });

    [Fact]
    public void Two_claims() => AssertRefused(ProfileViolation.NotOneClaim, "nameSpaces", b => b.MoreItems.Add(new Fields()
        .Set("digestID", Int(1)).Set("random", Bytes(new byte[32])).Set("elementIdentifier", Text("age_over_21")).Set("elementValue", True)));

    [Fact]
    public void A_second_namespace_with_no_items() => AssertRefused(ProfileViolation.NotOneClaim, "nameSpaces", b =>
        b.NameSpaces = Map((Text(Type), Cbor.List(b.EncodedItem)), (Text("tag-12345"), Cbor.List())));

    [Fact]
    public void An_extra_digest() => AssertRefused(ProfileViolation.NotOneClaim, "mso.valueDigests", b =>
        b.ValueDigests = Map((Text(Type), Map((Int(0), Digest(b)), (Int(1), Bytes(new byte[32]))))));

    [Fact]
    public void An_extra_digest_namespace() => AssertRefused(ProfileViolation.NotOneClaim, "mso.valueDigests", b =>
        b.ValueDigests = Map((Text(Type), Map((Int(0), Digest(b)))), (Text("tag-12345"), Map((Int(0), Bytes(new byte[32]))))));

    [Fact]
    public void An_empty_digest_namespace() => AssertRefused(ProfileViolation.NotOneClaim, "mso.valueDigests", b =>
        b.ValueDigests = Map((Text(Type), Map((Int(0), Digest(b)))), (Text("tag-12345"), Map())));

    [Fact]
    public void Digest_id_not_0() => AssertRefused(ProfileViolation.WrongFixedValue, "digestID", b =>
    {
        b.Item.Set("digestID", Int(1));
        b.ValueDigests = Map((Text(Type), Map((Int(1), Digest(b)))));
    });

    [Fact]
    public void Signed_digest_id_not_0() => AssertRefused(ProfileViolation.WrongFixedValue, "mso.valueDigests", b =>
        b.ValueDigests = Map((Text(Type), Map((Int(1), Digest(b))))));

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Random_not_32_bytes(int size) => AssertRefused(ProfileViolation.WrongFixedValue, "random", b => b.Item.Set("random", Bytes(new byte[size])));

    [Fact] public void Mso_version() => AssertRefused(ProfileViolation.WrongFixedValue, "mso.version", b => b.Mso.Set("version", Text("1.1")));
    [Fact] public void Hash() => AssertRefused(ProfileViolation.WrongFixedValue, "mso.digestAlgorithm", b => b.Mso.Set("digestAlgorithm", Text("SHA-512")));
    [Fact] public void Issuer_algorithm() => AssertRefused(ProfileViolation.WrongFixedValue, "issuerAuth.protected.1", b => b.ProtectedHeaders.Set(1, Int(-7)));
    [Fact] public void Device_key_type() => AssertRefused(ProfileViolation.WrongFixedValue, "mso.deviceKeyInfo.deviceKey.1", b => b.DeviceKey.Set(1, Int(2)));
    [Fact] public void Device_key_algorithm() => AssertRefused(ProfileViolation.WrongFixedValue, "mso.deviceKeyInfo.deviceKey.3", b => b.DeviceKey.Set(3, Int(-7)));

    [Theory]
    [InlineData("f4")] // false
    [InlineData("f6")] // null
    [InlineData("01")]
    [InlineData("6474727565")] // "true"
    [InlineData("81f5")] // [true]
    [InlineData("c1f5")] // 1(true)
    public void Value_not_true(string cbor) => AssertRefused(ProfileViolation.ValueNotTrue, "elementValue", b => b.Item.Set("elementValue", Hex(cbor)));

    [Theory]
    [InlineData("2026-12-21T00:00:01Z", "2026-12-21T00:00:01Z", "2027-01-11T00:00:01Z")] // Not midnight.
    [InlineData("2026-12-22T00:00:00Z", "2026-12-22T00:00:00Z", "2027-01-12T00:00:00Z")] // Tuesdays.
    [InlineData("2026-12-22T00:00:00Z", "2026-12-22T00:00:00Z", "2027-01-11T00:00:00Z")] // Only the end is a Monday.
    [InlineData("2026-12-21T00:00:01Z", "2026-12-21T00:00:00Z", "2027-01-11T00:00:00Z")] // Signed differs by a second.
    [InlineData("2026-12-14T00:00:00Z", "2026-12-21T00:00:00Z", "2027-01-11T00:00:00Z")] // Signed differs by a week.
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", "2027-01-11T00:00:01Z")] // Ends a second late.
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", "2027-01-10T00:00:00Z")] // Ends on a Sunday.
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", "2027-03-29T00:00:00Z")] // 14 weeks.
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", "2026-12-28T00:00:00Z")] // 1 week.
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z")] // Nothing.
    [InlineData("2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z", "2026-11-30T00:00:00Z")] // Backwards.
    [InlineData("0001-01-02T00:00:00Z", "0001-01-02T00:00:00Z", "0001-01-23T00:00:00Z")] // The ends of the calendar must not crash.
    [InlineData("9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z")]
    public void Dates_not_weekly(string signed, string from, string until) => AssertRefused(ProfileViolation.DatesNotWeekly, "mso.validityInfo", b =>
        b.Validity.Set("signed", Date(signed)).Set("validFrom", Date(from)).Set("validUntil", Date(until)));

    [Theory]
    [InlineData("2027-01-04T00:00:00Z")] // 2 weeks, the shortest.
    [InlineData("2027-03-22T00:00:00Z")] // 13 weeks, the longest.
    public void Shortest_and_longest_dates_are_allowed(string until)
    {
        var builder = new CredentialBuilder();
        builder.Validity.Set("validUntil", Date(until));
        Assert.Equal(MdocClaim.AgeOver18, IssuerSigned.Parse(builder.Build()).RequireProfile());
    }

    private static byte[] Digest(CredentialBuilder builder) => Bytes(SHA256.HashData(builder.EncodedItem));

    public static TheoryData<string, string> Orders => new() { { "item", "item" }, { "mso", "mso" }, { "device key", "mso" }, { "dates", "mso" } };

    /// <summary>Correctly signed, with every value right. Only the order of the fields in one signed part is not the one in the specification.</summary>
    [Theory, MemberData(nameof(Orders))]
    public void Signed_fields_in_another_order(string part, string field)
    {
        void Change(CredentialBuilder b) => (part switch { "item" => b.Item, "mso" => b.Mso, "device key" => b.DeviceKey, _ => b.Validity }).Reverse();
        AssertRefused(ProfileViolation.WrongEncoding, field, Change);

        // Still readable, because only the profile fixes the order.
        var builder = new CredentialBuilder();
        Change(builder);
        Assert.True(IssuerSigned.Parse(builder.Build()).VerifyIssuer());
    }
}
