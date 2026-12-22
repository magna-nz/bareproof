using Bareproof.Core;

namespace Bareproof.Tests;

public class CryptoAndFormatTests
{
    private static byte[] Vector(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", name));
    private static readonly byte[] VectorSeed = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

    [Fact]
    public void Derives_the_same_public_key_as_openssl() => Assert.Equal(Vector("openssl-public.bin"), MlDsa65.GetPublicKey(VectorSeed));

    [Fact]
    public void Accepts_an_openssl_signature() =>
        Assert.True(MlDsa65.Verify(Vector("openssl-public.bin"), Vector("message.bin"), Vector("openssl-signature.bin"), SignaturePurpose.Presentation));

    [Fact]
    public void Signature_for_one_purpose_fails_for_another() =>
        Assert.False(MlDsa65.Verify(Vector("openssl-public.bin"), Vector("message.bin"), Vector("openssl-signature.bin"), SignaturePurpose.Credential));

    [Fact]
    public void Writes_a_signature_for_openssl_to_check()
    {
        var signature = MlDsa65.Sign(VectorSeed, Vector("message.bin"), SignaturePurpose.Presentation);
        Assert.Equal(MlDsa65.SignatureSize, signature.Length);
        if (Environment.GetEnvironmentVariable("BAREPROOF_SIGNATURE_OUT") is { } file) File.WriteAllBytes(file, signature);
    }

    [Fact]
    public void Rejects_every_truncation_and_trailing_bytes()
    {
        var good = new PresentationRequest("https://a", "c", ["i"], new byte[32], 5).Encode();
        PresentationRequest.Decode(good);
        for (var n = 0; n < good.Length; n++) Assert.Throws<MalformedMessageException>(() => PresentationRequest.Decode(good.AsSpan(0, n)));
        Assert.Throws<MalformedMessageException>(() => PresentationRequest.Decode([.. good, 0]));
    }

    [Fact]
    public void Random_bytes_never_cause_an_unexpected_error()
    {
        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var data = new byte[random.Next(200)];
            random.NextBytes(data);
            if (data.Length > 1) { data[0] = 1; data[1] = (byte)random.Next(1, 8); }
            foreach (Action decode in new Action[] { () => PresentationRequest.Decode(data), () => PresentationResponse.Decode(data),
                () => IssuanceRequest.Decode(data), () => IssuanceResponse.Decode(data), () => IssuanceChallenge.Decode(data), () => IssuerKeySet.Decode(data) })
                try { decode(); } catch (MalformedMessageException) { }
        }
    }
}
