using System.Text;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using Bareproof.Testing.Tests.Support;
using Bareproof.Verifier.OpenId;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace Bareproof.Testing.Tests;

/// <summary>Every batch an issuer may allow can be collected.</summary>
public class BatchTests
{
    private const int MiB = 1024 * 1024;

    [Theory]
    [InlineData(1)]
    [InlineData(20)]
    [InlineData(80)]
    [InlineData(100)]
    public async Task A_batch_of_any_allowed_size_is_collected(int size)
    {
        using var net = new Net(issuerOptions: new() { IssuerId = Net.IssuerId, Facts = [Net.Over18], MaxBatchSize = 100 });
        Assert.Equal(size, await net.CollectAsync(size));
        Assert.Equal(size, net.Wallet.CredentialsLeft(Net.Over18.Claim));
        if (size < 100) return;
        var result = await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true));
        Assert.Equal((ProofFailure.None, size - 1), (result.Failure, net.Wallet.CredentialsLeft(Net.Over18.Claim)));
    }

    /// <summary>The longest document type, element, certificate name and DNS name of an issuer.</summary>
    [Fact]
    public async Task The_largest_batch_fits_with_the_longest_names()
    {
        var fact = Fact.Define(new string('a', 40), 9999, "a." + new string('b', 98), "Longest", Rule.IsTrue("member"));
        var label = new string('a', 63);
        var issuerId = $"https://{label}.{label}.{label}.{new string('a', 49)}:65535";
        Assert.Equal(255, issuerId.Length);
        var certificate = await Certificates.CreateIssuerAsync(TestKeys.Issuer, new string('\u4e00', 64), TestKeys.NotBefore, TestKeys.NotAfter);
        using var net = new Net(issuerOptions: new() { IssuerId = issuerId, Facts = [fact], MaxBatchSize = 100 }, issuerKeys: new CertifiedKey(TestKeys.Issuer, certificate));
        var published = (await net.Issuer.GetDescriptionAsync()).ToText();
        net.Trust = new TrustSnapshot([new Core.TrustedIssuer(IssuerDescription.Parse(published), new HashSet<MdocClaim> { fact.Claim })], []);
        var replyBytes = 0;
        net.Change = (path, reply) =>
        {
            if (path == "/credential") replyBytes = reply.Content.ReadAsByteArrayAsync().Result.Length;
            return reply;
        };

        Assert.Equal(100, await net.CollectAsync(100, fact));
        Assert.InRange(replyBytes, 3 * MiB / 2, 2 * MiB);
        Assert.InRange(Encoding.UTF8.GetByteCount(Assert.Single(net.SentTo("/credential")).Body), 1, MiB); // The issuer's limit.

        var policy = ProofPolicy.Require(fact.Claim);
        var result = await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(policy), _ => true), policy);
        Assert.Equal((ProofFailure.None, 99), (result.Failure, net.Wallet.CredentialsLeft(fact.Claim)));
    }

    /// <summary>A certificate made with other software may have more in it than ours.</summary>
    [Theory]
    [InlineData(8 * 1024)]
    [InlineData(48 * 1024)]
    public async Task The_largest_batch_fits_with_a_large_certificate(int extra)
    {
        var certificate = await WithExtensionAsync(TestKeys.IssuerCertificate, extra);
        using var net = new Net(issuerOptions: new() { IssuerId = Net.IssuerId, Facts = [Net.Over18], MaxBatchSize = 100 }, issuerKeys: new CertifiedKey(TestKeys.Issuer, certificate))
        {
            Trust = Net.Trusting(certificate, Net.Over18.Claim),
        };
        Assert.Equal(100, await net.CollectAsync(100));
        Assert.Equal(ProofFailure.None, (await net.CompleteAsync(await net.Wallet.PresentAsync(await net.AskAsync(), _ => true))).Failure);
    }

    /// <summary>The same certificate with an unknown extension that is not critical.</summary>
    private static async Task<byte[]> WithExtensionAsync(byte[] der, int size)
    {
        var old = X509CertificateStructure.GetInstance(der).TbsCertificate;
        var extensions = new X509ExtensionsGenerator();
        foreach (var oid in old.Extensions.GetExtensionOids()) extensions.AddExtension(oid, old.Extensions.GetExtension(oid));
        extensions.AddExtension(new DerObjectIdentifier("1.3.6.1.4.1.99999.1"), false, new byte[size]);
        var generator = new V3TbsCertificateGenerator();
        generator.SetSerialNumber(old.SerialNumber);
        generator.SetSignature(old.Signature);
        generator.SetIssuer(old.Issuer);
        generator.SetSubject(old.Subject);
        generator.SetStartDate(old.StartDate);
        generator.SetEndDate(old.EndDate);
        generator.SetSubjectPublicKeyInfo(old.SubjectPublicKeyInfo);
        generator.SetExtensions(extensions.Generate());
        var signedPart = generator.GenerateTbsCertificate();
        return new DerSequence(signedPart, old.Signature, new DerBitString(await TestKeys.Issuer.SignAsync(signedPart.GetDerEncoded()))).GetDerEncoded();
    }
}
