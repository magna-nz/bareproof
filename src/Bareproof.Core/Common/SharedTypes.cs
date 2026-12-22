namespace Bareproof.Core;

/// <summary>An HTTP reply for the app to send as it is.</summary>
public sealed record ProtocolReply(int Status, string ContentType, string Body);

/// <summary>A yes/no fact in a document type.</summary>
public sealed record MdocClaim(string DocType, string Namespace, string Element)
{
    public static MdocClaim AgeOver18 { get; } = new("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18");
}

/// <summary>What an issuer publishes. Current certificate first.</summary>
public sealed record IssuerDescription(string IssuerId, int LifetimeWeeks, IReadOnlyList<byte[]> Certificates);

/// <summary>A key that signs with ML-DSA-65 and an empty context. May live in a key service.</summary>
public interface ISigningKey
{
    byte[] PublicKey { get; }
    Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default);
}

public sealed record CertifiedKey(ISigningKey Key, byte[] CertificateDer);
