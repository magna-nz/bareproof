using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Bareproof.Core.Crypto;
using Bareproof.Core.Tests.Support;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class CertificateTests
{
    private static readonly AlgorithmIdentifier MlDsa65 = new(NistObjectIdentifiers.id_ml_dsa_65);

    /// <summary>A certificate with changeable parts, signed properly unless told otherwise.</summary>
    private sealed class Builder
    {
        public string Issuer = "CN=Test", Subject = "CN=Test";
        public AlgorithmIdentifier Outer = MlDsa65, Inner = MlDsa65, Key = MlDsa65;
        public byte[] PublicKey = TestKeys.Site.PublicKey, SignWith = SiteSeed;
        public DateTimeOffset Start = NotBefore, End = NotAfter;
        public bool Version1;
        public readonly List<(DerObjectIdentifier Oid, bool Critical, Asn1Encodable Value)> Extensions =
        [
            (X509Extensions.BasicConstraints, true, new BasicConstraints(false)),
            (X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.DigitalSignature)),
        ];

        public void Replace(DerObjectIdentifier oid, Asn1Encodable? value)
        {
            Assert.Equal(1, Extensions.RemoveAll(e => e.Oid.Equals(oid)));
            if (value is not null) Extensions.Add((oid, true, value));
        }

        public void AddNames(params GeneralName[] names) => Extensions.Add((X509Extensions.SubjectAlternativeName, false, new DerSequence(names)));

        private static DerOctetString Octets(Asn1Encodable value) => value is Loose loose ? new(loose.Bytes) : new(value);

        public byte[] Build()
        {
            var body = new Asn1EncodableVector();
            if (!Version1) body.Add(new DerTaggedObject(true, 0, DerInteger.ValueOf(2)));
            body.Add(DerInteger.ValueOf(5), Inner, new X509Name(Issuer), new DerSequence(new Time(Start.UtcDateTime), new Time(End.UtcDateTime)),
                new X509Name(Subject), new SubjectPublicKeyInfo(Key, PublicKey));
            if (Extensions.Count > 0)
            {
                // Built by hand, because the library refuses to write a repeated extension.
                var list = Extensions.Select(e => e.Critical
                    ? new DerSequence(e.Oid, DerBoolean.True, Octets(e.Value))
                    : new DerSequence(e.Oid, Octets(e.Value)));
                body.Add(new DerTaggedObject(true, 3, new DerSequence(list.ToArray<Asn1Encodable>())));
            }
            var signedPart = new DerSequence(body);
            return new DerSequence(signedPart, Outer, new DerBitString(MlDsa.Sign(SignWith, signedPart.GetDerEncoded()))).GetDerEncoded();
        }
    }

    private static void AssertRefused(string problem, Action<Builder> change)
    {
        Certificates.Read(new Builder().Build()); // The control.
        var builder = new Builder();
        change(builder);
        Assert.Contains(problem, Assert.Throws<FormatException>(() => Certificates.Read(builder.Build())).Message);
    }

    [Fact]
    public async Task Creates_an_issuer_certificate()
    {
        var info = Certificates.Read(await Certificates.CreateIssuerAsync(Issuer, "Zoë, O=Fake \"Bank\"", NotBefore, NotAfter));
        Assert.Equal(Issuer.PublicKey, info.PublicKey);
        Assert.Equal((NotBefore, NotAfter, null), (info.NotBefore, info.NotAfter, info.Host));
    }

    [Fact]
    public async Task A_name_cannot_add_other_parts()
    {
        var der = await Certificates.CreateIssuerAsync(Issuer, "A, O=Bank", NotBefore, NotAfter);
        var subject = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(der)).Subject;
        Assert.Equal(["A, O=Bank"], subject.GetValueList());
    }

    [Theory]
    [InlineData("shop.example")]
    [InlineData("a.b.c.shop.example")]
    [InlineData("a23456789012345678901234567890123456789012345678901234567890.b23456789012345678901234567890.example")] // Longer than a common name may be.
    public async Task Creates_a_site_certificate(string host)
    {
        var info = Certificates.Read(await Certificates.CreateSiteAsync(Site, host, NotBefore, NotAfter));
        Assert.Equal(Site.PublicKey, info.PublicKey);
        Assert.Equal((NotBefore, NotAfter, host), (info.NotBefore, info.NotAfter, info.Host));
    }

    [Fact]
    public async Task Dates_work_after_2050_and_drop_fractions()
    {
        var (start, end) = (new DateTimeOffset(2049, 12, 31, 23, 59, 59, 900, TimeSpan.Zero), new DateTimeOffset(2051, 1, 1, 2, 0, 0, TimeSpan.FromHours(2)));
        var info = Certificates.Read(await Certificates.CreateIssuerAsync(Issuer, "Test", start, end));
        Assert.Equal(new DateTimeOffset(2049, 12, 31, 23, 59, 59, TimeSpan.Zero), info.NotBefore);
        Assert.Equal(end, info.NotAfter);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")] // 65
    public async Task Refuses_a_bad_name(string name)
    {
        await Certificates.CreateIssuerAsync(Issuer, new string('a', 64), NotBefore, NotAfter);
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateIssuerAsync(Issuer, name, NotBefore, NotAfter));
    }

    [Theory]
    [InlineData("")]
    [InlineData("https://shop.example")]
    [InlineData("shop.example/path")]
    [InlineData("shop.example.")]
    [InlineData("shop.example:443")]
    [InlineData("*.shop.example")]
    [InlineData("shop example")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public async Task Refuses_a_host_that_is_not_a_dns_name(string host)
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateSiteAsync(Site, host, NotBefore, NotAfter));
        AssertRefused(host == "" ? "" : "bad host", b => b.AddNames(new GeneralName(GeneralName.DnsName, host)));
    }

    [Fact]
    public async Task Refuses_to_create_one_that_ends_before_it_starts()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateIssuerAsync(Issuer, "Test", NotBefore, NotBefore));
        await Assert.ThrowsAsync<ArgumentException>(() => Certificates.CreateSiteAsync(Site, "shop.example", NotAfter, NotBefore));
    }

    private sealed class WrongKey : ISigningKey
    {
        public byte[] PublicKey => Issuer.PublicKey;
        public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default) => Site.SignAsync(message, ct);
    }

    [Fact]
    public async Task Refuses_a_key_service_that_signs_wrongly() =>
        await Assert.ThrowsAsync<FormatException>(() => Certificates.CreateIssuerAsync(new WrongKey(), "Test", NotBefore, NotAfter));

    [Fact]
    public void Reads_openssl_certificates()
    {
        var issuer = Certificates.Read(Vector("openssl/issuer.der"));
        Assert.Equal(Vector("openssl/public.bin"), issuer.PublicKey);
        Assert.Equal((new DateTimeOffset(2026, 12, 21, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 12, 20, 0, 0, 0, TimeSpan.Zero), null), (issuer.NotBefore, issuer.NotAfter, issuer.Host));
        Assert.Equal("shop.example", Certificates.Read(Vector("openssl/site.der")).Host);
        Assert.Throws<FormatException>(() => Certificates.Read(Vector("openssl/authority.der")));
    }

    // check-ours.sh has OpenSSL read and verify these same files.
    [Fact]
    public void Reads_our_certificates_that_openssl_accepted()
    {
        Assert.Null(Certificates.Read(Vector("openssl/ours-issuer.der")).Host);
        Assert.Equal("shop.example", Certificates.Read(Vector("openssl/ours-site.der")).Host);
    }

    [Fact] public void Version_1() => AssertRefused("version", b => { b.Version1 = true; b.Extensions.Clear(); });
    [Fact] public void Outer_algorithm() => AssertRefused("signature algorithm", b => b.Outer = new(NistObjectIdentifiers.id_ml_dsa_44));
    [Fact] public void Inner_algorithm() => AssertRefused("signature algorithm", b => b.Inner = new(NistObjectIdentifiers.id_ml_dsa_44));
    [Fact] public void Outer_parameters() => AssertRefused("signature algorithm", b => b.Outer = new(NistObjectIdentifiers.id_ml_dsa_65, DerNull.Instance));
    [Fact] public void Inner_parameters() => AssertRefused("signature algorithm", b => b.Inner = new(NistObjectIdentifiers.id_ml_dsa_65, DerNull.Instance));
    [Fact] public void Key_algorithm() => AssertRefused("key algorithm", b => b.Key = new(NistObjectIdentifiers.id_ml_dsa_87));
    [Fact] public void Key_parameters() => AssertRefused("key algorithm", b => b.Key = new(NistObjectIdentifiers.id_ml_dsa_65, DerNull.Instance));
    [Fact] public void Key_size() => AssertRefused("own key", b => b.PublicKey = [.. b.PublicKey, 0]);
    [Fact] public void Issued_by_someone_else() => AssertRefused("self-issued", b => b.Issuer = "CN=Other");
    [Fact] public void Signed_by_another_key() => AssertRefused("own key", b => b.SignWith = IssuerSeed);
    [Fact] public void Ends_when_it_starts() => AssertRefused("ends before", b => b.End = b.Start);
    [Fact] public void No_extensions() => AssertRefused("no extensions", b => b.Extensions.Clear());
    [Fact] public void No_key_usage() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, null));
    [Fact] public void Extra_key_usage() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new KeyUsage(KeyUsage.DigitalSignature | KeyUsage.KeyCertSign)));
    [Fact] public void Extra_key_usage_in_the_second_byte() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new KeyUsage(KeyUsage.DigitalSignature | KeyUsage.DecipherOnly)));
    [Fact] public void Other_key_usage() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new KeyUsage(KeyUsage.NonRepudiation)));
    [Fact] public void No_basic_constraints() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, null));
    [Fact] public void An_authority() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, new BasicConstraints(true)));
    [Fact] public void Unknown_critical_extension() => AssertRefused("critical", b => b.Extensions.Add((new DerObjectIdentifier("1.2.3.4"), true, DerNull.Instance)));
    [Fact] public void Repeated_extension() => AssertRefused("", b => b.Extensions.Add(b.Extensions[1]));
    [Fact] public void Constraints_that_spell_out_the_default() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, new DerSequence(DerBoolean.False)));
    [Fact] public void Constraints_with_a_path_length() => AssertRefused("CA", b => b.Replace(X509Extensions.BasicConstraints, new DerSequence(DerInteger.ValueOf(0))));
    [Fact] public void Key_usage_with_a_spare_byte() => AssertRefused("key usage", b => b.Replace(X509Extensions.KeyUsage, new DerBitString([0x80, 0], 7)));
    [Fact] public void Host_in_a_loose_encoding() => AssertRefused("not DER", b => b.Extensions.Add((X509Extensions.SubjectAlternativeName, false, new Loose([0x30, 0x80, 0x82, 12, .. "shop.example"u8, 0, 0]))));

    /// <summary>Goes into the certificate exactly as given.</summary>
    private sealed class Loose(byte[] bytes) : Asn1Encodable
    {
        public byte[] Bytes => bytes;
        public override Asn1Object ToAsn1Object() => Asn1Object.FromByteArray(bytes);
    }

    [Fact] public void Two_hosts() => AssertRefused("exactly one host", b => b.AddNames(new(GeneralName.DnsName, "a.example"), new(GeneralName.DnsName, "b.example")));
    [Fact] public void Host_and_email() => AssertRefused("exactly one host", b => b.AddNames(new(GeneralName.DnsName, "a.example"), new(GeneralName.Rfc822Name, "a@b.example")));
    [Fact] public void Address_and_not_a_host() => AssertRefused("exactly one host", b => b.AddNames(new GeneralName(GeneralName.IPAddress, "127.0.0.1")));
    [Fact] public void Empty_alternative_name() => AssertRefused("", b => b.AddNames());
    [Fact] public void Host_with_a_hidden_end() => AssertRefused("bad host", b => b.AddNames(new GeneralName(GeneralName.DnsName, "shop.example\0.evil.example")));

    [Fact]
    public void Unknown_extensions_are_allowed_unless_critical()
    {
        var builder = new Builder();
        builder.Extensions.Add((new DerObjectIdentifier("1.2.3.4"), false, DerNull.Instance));
        builder.AddNames(new GeneralName(GeneralName.DnsName, "shop.example"));
        Assert.Equal("shop.example", Certificates.Read(builder.Build()).Host);
    }

    [Fact]
    public void Refuses_a_signature_made_with_a_context()
    {
        var good = new Builder().Build();
        Certificates.Read(good);
        var structure = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(good));
        var signer = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65, true);
        signer.Init(true, new Org.BouncyCastle.Crypto.Parameters.ParametersWithContext(
            Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.FromSeed(Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65, SiteSeed), [1]));
        signer.BlockUpdate(structure.TbsCertificate.GetDerEncoded());
        var bad = new DerSequence(structure.TbsCertificate, MlDsa65, new DerBitString(signer.GenerateSignature())).GetDerEncoded();
        Assert.Contains("own key", Assert.Throws<FormatException>(() => Certificates.Read(bad)).Message);
    }

    [Fact]
    public void Refuses_p256()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Test", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var der = request.CreateSelfSigned(NotBefore, NotAfter).RawData;
        Assert.Contains("algorithm", Assert.Throws<FormatException>(() => Certificates.Read(der)).Message);
    }

    [Fact]
    public void Accepts_only_one_encoding()
    {
        var good = new Builder().Build();
        Certificates.Read(good);
        Assert.Throws<FormatException>(() => Certificates.Read([.. good, 0]));
        Assert.Throws<FormatException>(() => Certificates.Read([.. good, .. good]));

        // The same certificate, with the outer size written in three bytes instead of two.
        Assert.Equal([0x30, 0x82], good[..2]);
        Assert.Throws<FormatException>(() => Certificates.Read([0x30, 0x83, 0x00, .. good[2..]]));
        // The same again, with an indefinite size.
        Assert.Throws<FormatException>(() => Certificates.Read([0x30, 0x80, .. good[4..], 0, 0]));

        var pem = "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(good) + "\n-----END CERTIFICATE-----\n";
        Assert.Throws<FormatException>(() => Certificates.Read(System.Text.Encoding.ASCII.GetBytes(pem)));
    }

    /// <summary>Correctly signed, but the serial number's size takes two bytes instead of one.</summary>
    [Fact]
    public void Refuses_looser_encoding_inside_the_signed_part()
    {
        byte[] Certificate(string serial)
        {
            var signedPart = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(new Builder().Build())).TbsCertificate.GetDerEncoded();
            Assert.Equal("A003020102020105", Convert.ToHexString(signedPart[4..12])); // Version 3, then serial number 5.
            var changed = Sequence([.. signedPart[4..9], .. Convert.FromHexString(serial), .. signedPart[12..]]);
            return Sequence([.. changed, .. MlDsa65.GetDerEncoded(), .. new DerBitString(MlDsa.Sign(SiteSeed, changed)).GetDerEncoded()]);
        }
        static byte[] Sequence(byte[] content) => [0x30, 0x82, (byte)(content.Length >> 8), (byte)content.Length, .. content];

        Certificates.Read(Certificate("020105"));
        Assert.Contains("not DER", Assert.Throws<FormatException>(() => Certificates.Read(Certificate("02810105"))).Message);
    }

    /// <summary>A stack overflow would end the whole process, so this runs on a small stack, with far more levels than any real input.</summary>
    [Theory]
    [InlineData(100)]
    [InlineData(15_000)]
    [InlineData(1_000_000)]
    public void Deep_nesting_does_not_crash(int levels)
    {
        var sized = new byte[levels * 6];
        for (var i = 0; i < levels; i++)
        {
            sized[i * 6] = 0x30;
            sized[i * 6 + 1] = 0x84;
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(sized.AsSpan(i * 6 + 2), (levels - i - 1) * 6);
        }
        byte[] indefinite = [.. Enumerable.Repeat(new byte[] { 0x30, 0x80 }, levels).SelectMany(b => b)];

        Exception? error = null;
        var thread = new Thread(() => error = Record.Exception(() =>
        {
            Assert.Throws<FormatException>(() => Certificates.Read(sized));
            Assert.Throws<FormatException>(() => Certificates.Read(indefinite));
            Assert.Throws<FormatException>(() => Certificates.Read([0x30, 0x84, .. Size(sized.Length + 4), 0x30, 0x02, 0x05, 0x00, .. sized]));
        }), 256 * 1024);
        thread.Start();
        thread.Join();
        Assert.Null(error);

        static byte[] Size(int size) => [(byte)(size >> 24), (byte)(size >> 16), (byte)(size >> 8), (byte)size];
    }

    [Fact]
    public void Missing_or_random_data_is_a_format_error()
    {
        Assert.Throws<FormatException>(() => Certificates.Read(null!));
        Assert.Throws<FormatException>(() => Certificates.Read([]));
        var random = new Random(1);
        for (var i = 0; i < 10_000; i++)
        {
            var data = new byte[random.Next(1, 200)];
            random.NextBytes(data);
            if (i % 2 == 0) data[0] = 0x30;
            Assert.Throws<FormatException>(() => Certificates.Read(data));
        }
    }
}
