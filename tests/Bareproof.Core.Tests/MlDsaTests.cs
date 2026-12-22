using System.Text.Json;
using Bareproof.Core.Crypto;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class MlDsaTests
{
    private static readonly byte[] OpenSslSeed = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
    private static readonly byte[] Message = Vector("openssl/message.bin");
    private static readonly byte[] PublicKey = Vector("openssl/public.bin");

    [Fact]
    public void Derives_the_same_public_key_as_openssl() => Assert.Equal(PublicKey, MlDsa.GetPublicKey(OpenSslSeed));

    [Fact]
    public void Accepts_an_openssl_signature() => Assert.True(MlDsa.Verify(PublicKey, Message, Vector("openssl/signature.bin")));

    [Fact]
    public void Refuses_an_openssl_signature_that_has_a_context() =>
        Assert.False(MlDsa.Verify(PublicKey, Message, Vector("openssl/signature-with-context.bin")));

    // check-ours.sh has OpenSSL verify this same file.
    [Fact]
    public void Accepts_our_signature_that_openssl_accepted() => Assert.True(MlDsa.Verify(PublicKey, Message, Vector("openssl/ours-signature.bin")));

    /// <summary>Also makes the files that check-ours.sh gives to OpenSSL, if asked to.</summary>
    [Fact]
    public async Task Signs_so_that_the_openssl_key_verifies()
    {
        var signature = MlDsa.Sign(OpenSslSeed, Message);
        Assert.True(MlDsa.Verify(PublicKey, Message, signature));

        if (Environment.GetEnvironmentVariable("BAREPROOF_VECTORS_OUT") is not { } folder) return;
        var key = new SoftwareSigningKey(OpenSslSeed);
        File.WriteAllBytes(Path.Combine(folder, "ours-signature.bin"), signature);
        File.WriteAllBytes(Path.Combine(folder, "ours-issuer.der"), await Certificates.CreateIssuerAsync(key, "Our issuer", NotBefore, NotAfter));
        File.WriteAllBytes(Path.Combine(folder, "ours-site.der"), await Certificates.CreateSiteAsync(key, "shop.example", NotBefore, NotAfter));
    }

    [Theory]
    [InlineData("rfc9964-jose.json")]
    [InlineData("rfc9964-cose.json")]
    public void Matches_the_rfc_9964_examples(string file)
    {
        using var vector = JsonDocument.Parse(Vector(file));
        byte[] Get(string name) => Convert.FromHexString(vector.RootElement.GetProperty(name).GetString()!);

        Assert.Equal(Get("raw_public_key"), MlDsa.GetPublicKey(Get("seedHex")));
        Assert.True(MlDsa.Verify(Get("raw_public_key"), Get("raw_to_be_signed"), Get("raw_signature")));
        Assert.False(MlDsa.Verify(Get("raw_public_key"), Flip(Get("raw_to_be_signed"), 0), Get("raw_signature")));
    }

    [Fact]
    public void Refuses_a_changed_bit_anywhere()
    {
        var signature = Vector("openssl/signature.bin");
        Parallel.For(0, signature.Length, i => Assert.False(MlDsa.Verify(PublicKey, Message, Flip(signature, i, i % 8)), $"signature byte {i}"));
        Parallel.For(0, PublicKey.Length, i => Assert.False(MlDsa.Verify(Flip(PublicKey, i, i % 8), Message, signature), $"key byte {i}"));
        for (var i = 0; i < Message.Length; i++) Assert.False(MlDsa.Verify(PublicKey, Flip(Message, i), signature));
    }

    [Fact]
    public void Bad_sizes_are_false_and_never_throw()
    {
        var signature = Vector("openssl/signature.bin");
        Assert.True(MlDsa.Verify(PublicKey, Message, signature));

        Assert.False(MlDsa.Verify(null!, Message, signature));
        foreach (var size in new[] { 0, 1, 1312, 1951, 1953, 2592 }) Assert.False(MlDsa.Verify(new byte[size], Message, signature));
        foreach (var size in new[] { 0, 1, 2420, 3308, 3310, 4627 }) Assert.False(MlDsa.Verify(PublicKey, Message, new byte[size]));
        Assert.False(MlDsa.Verify(PublicKey, Message, [.. signature, 0]));
        Assert.False(MlDsa.Verify(PublicKey, [], signature));
    }

    [Fact]
    public void Random_keys_and_signatures_are_false_and_never_throw() => Parallel.For(0, 500, i =>
    {
        var random = new Random(i);
        var (key, signature) = (new byte[1952], new byte[3309]);
        random.NextBytes(key);
        random.NextBytes(signature);
        Assert.False(MlDsa.Verify(key, Message, signature));
    });

    [Fact]
    public void Signs_an_empty_message() => Assert.True(MlDsa.Verify(Issuer.PublicKey, [], MlDsa.Sign(IssuerSeed, [])));

    [Fact]
    public void Generates_different_seeds_of_32_bytes()
    {
        var seeds = Enumerable.Range(0, 100).Select(_ => MlDsa.GenerateSeed()).ToList();
        Assert.All(seeds, s => Assert.Equal(32, s.Length));
        Assert.Equal(100, seeds.Select(Convert.ToHexString).Distinct().Count());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Refuses_a_seed_of_the_wrong_size(int size)
    {
        Assert.Throws<ArgumentException>(() => MlDsa.GetPublicKey(new byte[size]));
        Assert.Throws<ArgumentException>(() => MlDsa.Sign(new byte[size], Message));
        Assert.Throws<ArgumentException>(() => new SoftwareSigningKey(new byte[size]));
    }

    [Fact]
    public async Task A_software_key_keeps_its_own_copy_of_the_seed()
    {
        var seed = Seed(9);
        var key = new SoftwareSigningKey(seed);
        Assert.Equal(MlDsa.GetPublicKey(Seed(9)), key.PublicKey);
        Array.Clear(seed);
        var signature = await key.SignAsync(Message);
        Assert.True(MlDsa.Verify(key.PublicKey, Message, signature));
    }
}
