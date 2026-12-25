namespace Bareproof.Core.Tests;

public class ApiTests
{
    /// <summary>The contract's public types, and nothing more. Helpers stay internal.</summary>
    [Fact]
    public void Only_the_contracts_types_are_public()
    {
        string[] expected =
        [
            "Crypto.CertificateInfo", "Crypto.Certificates", "Crypto.MlDsa", "Crypto.SoftwareSigningKey",
            "Jose.AnswerEncryption", "Jose.AnswerKey",
            "Jose.Base64Url", "Jose.Jwk", "Jose.MalformedJoseException", "Jose.SignedJwt", "Jose.StrictJson",
            "Keys.CachedSecretSource", "Keys.IKeyRing", "Keys.ISecretSource", "Keys.KeySet", "Keys.NewKey", "Keys.SecretKeyRing",
            "Keys.SecretUnavailableException", "Keys.SigningKeyException", "Keys.StaticKeyRing", "Keys.StaticSecretSource", "Keys.TextSecretSource",
            "Mdoc.DeviceResponse", "Mdoc.IssuerSigned", "Mdoc.MalformedMdocException", "Mdoc.MdocItem", "Mdoc.ProfileViolation",
            "Mdoc.ProfileViolationException", "Mdoc.SessionTranscript", "Mdoc.ValidityPeriod",
            "Rules.Fact", "Rules.Rule", "Rules.Truth", "Rules.UserAttributes",
            "Trust.ITrustListHistory", "Trust.ITrustSource", "Trust.MalformedTrustListException", "Trust.SeenTrustList", "Trust.StaticTrustSource", "Trust.TrustList", "Trust.TrustListContent",
            "Trust.TrustListSource", "Trust.TrustSnapshot", "Trust.TrustUnavailableException", "Trust.WalletAttester",
        ];
        var actual = typeof(MdocClaim).Assembly.GetExportedTypes()
            .Where(t => t.Namespace != "Bareproof.Core").Select(t => t.FullName!["Bareproof.Core.".Length..]);
        Assert.Equal(expected, actual.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void The_first_claim_is_the_eu_age_proof() =>
        Assert.Equal(new MdocClaim("eu.europa.ec.av.1", "eu.europa.ec.av.1", "age_over_18"), MdocClaim.AgeOver18);
}
