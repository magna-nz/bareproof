using System.Formats.Asn1;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace Bareproof.Core.Crypto;

/// <param name="Host">The site's host. Null for an issuer.</param>
public sealed record CertificateInfo(byte[] PublicKey, DateTimeOffset NotBefore, DateTimeOffset NotAfter, string? Host);

/// <summary>The self-signed ML-DSA-65 certificates of contract section 4. Being readable does not make one trusted.</summary>
public static class Certificates
{
    private const int MaxNameLength = 64; // X.509 upper bound for a common name
    private const byte DigitalSignatureOnly = 0x80;

    private static readonly AlgorithmIdentifier MlDsa65 = new(NistObjectIdentifiers.id_ml_dsa_65);

    public static Task<byte[]> CreateIssuerAsync(ISigningKey key, string name, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > MaxNameLength) throw new ArgumentException("Name must be 1 to 64 characters.", nameof(name));
        return CreateAsync(key, name, null, notBefore, notAfter, ct);
    }

    public static Task<byte[]> CreateSiteAsync(ISigningKey key, string host, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct = default)
    {
        if (!IsHost(host)) throw new ArgumentException("Not a DNS host name.", nameof(host));
        return CreateAsync(key, host.Length <= MaxNameLength ? host : "Site", host, notBefore, notAfter, ct);
    }

    /// <exception cref="FormatException">Not a certificate that section 4 allows.</exception>
    public static CertificateInfo Read(byte[] der)
    {
        try
        {
            return ReadCore(der);
        }
        catch (Exception e) when (e is not FormatException)
        {
            // BouncyCastle reports bad input with many exception types.
            throw new FormatException("Not a valid certificate.", e);
        }
    }

    private static async Task<byte[]> CreateAsync(ISigningKey key, string name, string? host, DateTimeOffset notBefore, DateTimeOffset notAfter, CancellationToken ct)
    {
        if (notAfter <= notBefore) throw new ArgumentException("A certificate must end after it starts.", nameof(notAfter));

        var subject = new X509Name(new[] { X509Name.CN }, new[] { name });
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
        extensions.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.DigitalSignature));
        if (host is not null)
            extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, host)));

        var generator = new V3TbsCertificateGenerator();
        generator.SetSerialNumber(new DerInteger(new BigInteger(1, RandomNumberGenerator.GetBytes(16))));
        generator.SetSignature(MlDsa65);
        generator.SetIssuer(subject);
        generator.SetSubject(subject);
        generator.SetStartDate(new Time(notBefore.UtcDateTime));
        generator.SetEndDate(new Time(notAfter.UtcDateTime));
        generator.SetSubjectPublicKeyInfo(new SubjectPublicKeyInfo(MlDsa65, key.PublicKey));
        generator.SetExtensions(extensions.Generate());

        var signedPart = generator.GenerateTbsCertificate();
        var signature = await key.SignAsync(signedPart.GetDerEncoded(), ct).ConfigureAwait(false);
        var der = new DerSequence(signedPart, MlDsa65, new DerBitString(signature)).GetDerEncoded();
        Read(der); // Catches a key service that signs with the wrong algorithm or context.
        return der;
    }

    private static CertificateInfo ReadCore(byte[] der)
    {
        var certificate = X509CertificateStructure.GetInstance(Asn1Object.FromByteArray(der));
        Require(certificate.GetDerEncoded().AsSpan().SequenceEqual(der), "not DER"); // BouncyCastle also reads looser encodings.

        var signedPart = certificate.TbsCertificate;
        Require(signedPart.Version == 3, "not version 3");
        Require(IsMlDsa65(certificate.SignatureAlgorithm) && IsMlDsa65(signedPart.Signature), "wrong signature algorithm");
        Require(IsMlDsa65(signedPart.SubjectPublicKeyInfo.Algorithm), "wrong key algorithm");
        Require(signedPart.Issuer.GetDerEncoded().AsSpan().SequenceEqual(signedPart.Subject.GetDerEncoded()), "not self-issued");

        var publicKey = signedPart.SubjectPublicKeyInfo.PublicKey.GetOctets();
        var receivedSignedPart = new AsnReader(der, AsnEncodingRules.DER).ReadSequence().PeekEncodedValue();
        Require(MlDsa.Verify(publicKey, receivedSignedPart.Span, certificate.Signature.GetOctets()), "not signed by its own key");

        var notBefore = new DateTimeOffset(signedPart.StartDate.ToDateTime().ToUniversalTime());
        var notAfter = new DateTimeOffset(signedPart.EndDate.ToDateTime().ToUniversalTime());
        Require(notBefore < notAfter, "ends before it starts");

        return new CertificateInfo(publicKey, notBefore, notAfter, ReadExtensions(signedPart.Extensions));
    }

    /// <summary>Checks the extensions and returns the site's host, if there is one.</summary>
    private static string? ReadExtensions(X509Extensions? extensions)
    {
        Require(extensions is not null, "no extensions");
        foreach (var oid in extensions!.GetExtensionOids())
        {
            var known = oid.Equals(X509Extensions.KeyUsage) || oid.Equals(X509Extensions.BasicConstraints) || oid.Equals(X509Extensions.SubjectAlternativeName);
            Require(known || !extensions.GetExtension(oid).IsCritical, "unknown critical extension");
        }

        var keyUsage = extensions.GetExtension(X509Extensions.KeyUsage);
        Require(keyUsage is not null && keyUsage.Value.GetOctets() is [0x03, 0x02, 0x07, DigitalSignatureOnly], "key usage must be digitalSignature only");

        var constraints = extensions.GetExtension(X509Extensions.BasicConstraints);
        Require(constraints is not null && constraints.Value.GetOctets() is [0x30, 0x00], "must not be a CA"); // DER leaves out the default, "no".

        var alternativeName = extensions.GetExtension(X509Extensions.SubjectAlternativeName);
        if (alternativeName is null) return null;
        Require(alternativeName.GetParsedValue().GetDerEncoded().AsSpan().SequenceEqual(alternativeName.Value.GetOctets()), "not DER");
        var names = GeneralNames.GetInstance(alternativeName.GetParsedValue()).GetNames();
        Require(names is [{ TagNo: GeneralName.DnsName }], "must have exactly one host");
        var host = DerIA5String.GetInstance(names[0].Name).GetString();
        Require(IsHost(host), "bad host");
        return host;
    }

    private static bool IsMlDsa65(AlgorithmIdentifier algorithm) =>
        algorithm.Algorithm.Equals(NistObjectIdentifiers.id_ml_dsa_65) && algorithm.Parameters is null;

    internal static bool IsHost(string? host) => Uri.CheckHostName(host) == UriHostNameType.Dns && !host!.EndsWith('.');

    private static void Require(bool condition, string problem)
    {
        if (!condition) throw new FormatException($"Certificate refused: {problem}.");
    }
}
