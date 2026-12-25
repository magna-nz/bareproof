using Bareproof.Core.Crypto;

namespace Bareproof.Core;

/// <summary>An HTTP reply for the app to send as it is.</summary>
public sealed record ProtocolReply(int Status, string ContentType, string Body);

/// <summary>A yes/no fact in a document type.</summary>
public sealed record MdocClaim(string DocType, string Namespace, string Element)
{
    public static MdocClaim AgeOver18 { get; } = new("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18");
}

/// <summary>What an issuer publishes. Certificates may be in any order.</summary>
public sealed record IssuerDescription(string IssuerId, int LifetimeWeeks, IReadOnlyList<byte[]> Certificates)
{
    /// <summary>The certificate section 4 calls current. Null if none has started.</summary>
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public byte[]? CurrentCertificate(DateTimeOffset now)
    {
        var infos = CertificateSchedule.ReadAll(Certificates);
        CertificateSchedule.RequireIssuers(infos);
        return CertificateSchedule.CurrentIndex(infos, now) is { } index ? Certificates[index] : null;
    }

    /// <summary>Whether this issuer would itself have used this certificate with these dates.</summary>
    /// <exception cref="FormatException">A certificate of this issuer is not allowed, or two start together.</exception>
    internal bool CouldHaveIssued(byte[] certificate, Mdoc.ValidityPeriod dates) =>
        dates == Mdoc.ValidityPeriod.For(dates.Signed, LifetimeWeeks)
        && CurrentCertificate(dates.Signed) is { } current && current.AsSpan().SequenceEqual(certificate)
        && Crypto.Certificates.Read(certificate).NotAfter >= dates.ValidUntil;

    // Leaves the + in base64 as it is.
    private static readonly System.Text.Json.JsonSerializerOptions Compact = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>One line of text to give to sites that trust this issuer. It holds nothing secret, but a site must get it in a way that nobody can change.</summary>
    /// <exception cref="FormatException">Something in it is not allowed.</exception>
    public string ToText()
    {
        var text = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Trust.TrustList.WriteDescription(this).ToJsonString(Compact)));
        Parse(text); // One set of rules for writing and reading.
        return text;
    }

    /// <summary>Reads what <see cref="ToText"/> made.</summary>
    /// <exception cref="FormatException">It is damaged, or something in it is not allowed.</exception>
    public static IssuerDescription Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return Trust.TrustList.ReadDescription(text);
    }
}

/// <summary>An issuer, and the only facts it may state.</summary>
public sealed record TrustedIssuer(IssuerDescription Issuer, IReadOnlySet<MdocClaim> AllowedClaims);

/// <summary>A key that signs with ML-DSA-65 and an empty context. May live in a key service.</summary>
public interface ISigningKey
{
    byte[] PublicKey { get; }
    Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default);
}

public sealed record CertifiedKey(ISigningKey Key, byte[] CertificateDer);
