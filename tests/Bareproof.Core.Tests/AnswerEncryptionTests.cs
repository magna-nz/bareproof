using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Jose;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class AnswerEncryptionTests
{
    private const int Max = 10_000;
    private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("""{"vp_token":{"proof":["abc"]},"state":"xyz"}""");
    private static readonly AnswerKey Key = AnswerEncryption.CreateKey();
    private static readonly string KeyId = Key.PublicJwk["kid"]!.GetValue<string>();

    private static JsonElement Json(string json) => StrictJson.ParseObject(Encoding.UTF8.GetBytes(json), Max);
    private static JsonElement Json(JsonObject json) => Json(json.ToJsonString());
    private static byte[] Decrypt(string jwe, int max = Max) => AnswerEncryption.Decrypt(Key.PrivateKeyPkcs8, KeyId, jwe, max);

    private static void AssertRefused(string jwe, int max = Max) => AssertRefused(() => Decrypt(jwe, max));

    /// <summary>Every refusal looks the same from outside.</summary>
    private static void AssertRefused(Action decrypt)
    {
        var error = Assert.Throws<MalformedJoseException>(decrypt);
        Assert.Equal("The answer could not be decrypted.", error.Message);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public void The_check_for_health_pages_passes_when_encryption_works() => AnswerEncryption.CheckWorks();

    /// <summary>Encrypts by hand with any header, so that only the header can be the reason for a refusal.</summary>
    private static string Seal(Action<JsonObject> change, string? encryptedKey = null, int nonceSize = 12, int tagSize = 16)
    {
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var q = ephemeral.ExportParameters(false).Q;
        var header = new JsonObject
        {
            ["alg"] = "ECDH-ES", ["enc"] = "A256GCM", ["kid"] = KeyId,
            ["epk"] = new JsonObject { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = Base64Url.Encode(q.X), ["y"] = Base64Url.Encode(q.Y) },
        };
        change(header);
        var headerPart = Base64Url.Encode(Encoding.UTF8.GetBytes(header.ToJsonString()));

        using var recipient = ECDiffieHellman.Create();
        recipient.ImportPkcs8PrivateKey(Key.PrivateKeyPkcs8, out _);
        var contentKey = AnswerEncryption.DeriveKey(ephemeral.DeriveRawSecretAgreement(recipient.PublicKey), "A256GCM", Party(header, "apu"), Party(header, "apv"), 32);
        var (nonce, ciphertext, tag) = (new byte[12], new byte[Plaintext.Length], new byte[16]);
        using var aes = new AesGcm(contentKey, 16);
        aes.Encrypt(nonce, Plaintext, ciphertext, tag, Encoding.ASCII.GetBytes(headerPart));
        return $"{headerPart}.{encryptedKey}.{Base64Url.Encode(new byte[nonceSize])}.{Base64Url.Encode(ciphertext)}.{Base64Url.Encode(tag.AsSpan(0, tagSize))}"; // A shorter GCM tag is the start of the full one.
    }

    private static byte[] Party(JsonObject header, string name)
    {
        try { return header[name] is JsonValue value && value.TryGetValue<string>(out var text) ? Base64Url.Decode(text) : []; }
        catch (MalformedJoseException) { return []; }
    }

    private static void AssertHeaderRefused(Action<JsonObject> change)
    {
        Assert.Equal(Plaintext, Decrypt(Seal(_ => { }))); // The control.
        AssertRefused(Seal(change));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(200_000)]
    public void Decrypts_what_it_encrypts(int size)
    {
        var data = RandomNumberGenerator.GetBytes(size);
        Assert.Equal(data, Decrypt(AnswerEncryption.Encrypt(Json(Key.PublicJwk), data), 400_000));
    }

    [Fact]
    public void The_public_key_has_exactly_the_fields_of_section_7()
    {
        Assert.Equal(["kty", "crv", "x", "y", "use", "alg", "kid"], Key.PublicJwk.Select(p => p.Key));
        Assert.Equal(("EC", "P-256", "enc", "ECDH-ES"),
            ((string)Key.PublicJwk["kty"]!, (string)Key.PublicJwk["crv"]!, (string)Key.PublicJwk["use"]!, (string)Key.PublicJwk["alg"]!));
        Assert.Equal(32, Base64Url.Decode(KeyId).Length);
    }

    [Fact]
    public void Every_key_and_key_id_is_new()
    {
        var keys = Enumerable.Range(0, 20).Select(_ => AnswerEncryption.CreateKey()).ToArray();
        foreach (var field in new[] { "x", "kid" }) Assert.Equal(20, keys.Select(k => (string)k.PublicJwk[field]!).Distinct().Count());
    }

    [Fact]
    public void Every_message_has_a_new_ephemeral_key_and_nonce()
    {
        var parts = Enumerable.Range(0, 20).Select(_ => AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext).Split('.')).ToArray();
        Assert.Equal(20, parts.Select(p => Json(Encoding.UTF8.GetString(Base64Url.Decode(p[0]))).GetProperty("epk").GetProperty("x").GetString()).Distinct().Count());
        Assert.Equal(20, parts.Select(p => p[2]).Distinct().Count());
    }

    [Fact]
    public void The_header_says_only_what_is_needed()
    {
        var header = Json(Encoding.UTF8.GetString(Base64Url.Decode(AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext).Split('.')[0])));
        Assert.Equal(["alg", "enc", "kid", "epk"], header.EnumerateObject().Select(p => p.Name));
        Assert.Equal(["kty", "crv", "x", "y"], header.GetProperty("epk").EnumerateObject().Select(p => p.Name)); // Never d.
    }

    [Fact]
    public void Printing_a_key_does_not_show_its_private_part()
    {
        using var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(Key.PrivateKeyPkcs8, out _);
        var secret = key.ExportParameters(true).D!;
        var text = Key.ToString();
        Assert.Contains(KeyId, text); // The control: it does print something.
        foreach (var form in new[] { Convert.ToHexString(secret), Convert.ToBase64String(secret), Base64Url.Encode(secret), Convert.ToBase64String(Key.PrivateKeyPkcs8) })
            Assert.DoesNotContain(form, text, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 7518 Appendix C.
    private const string Alice = """{"kty":"EC","crv":"P-256","x":"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0","y":"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps"}""";
    private const string AliceD = "0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo";
    private const string Bob = """{"kty":"EC","crv":"P-256","x":"weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ","y":"e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck"}""";
    private const string BobD = "VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw";
    private static readonly byte[] Z =
    [
        158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156,
        251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
    ];

    private static ECDiffieHellman RfcKey(string jwk, string? d)
    {
        var json = Json(jwk);
        return ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = d is null ? null : Base64Url.Decode(d),
            Q = new ECPoint { X = Base64Url.Decode(json.GetProperty("x").GetString()!), Y = Base64Url.Decode(json.GetProperty("y").GetString()!) },
        });
    }

    [Fact]
    public void Matches_the_rfc_7518_key_derivation()
    {
        using var alice = RfcKey(Alice, AliceD);
        using var bob = RfcKey(Bob, BobD);
        Assert.Equal(Z, alice.DeriveRawSecretAgreement(bob.PublicKey));
        Assert.Equal(Z, bob.DeriveRawSecretAgreement(alice.PublicKey));
        Assert.Equal("VqqN6vgjbSBcIijNcacQGg", Base64Url.Encode(AnswerEncryption.DeriveKey(Z, "A128GCM", "Alice"u8.ToArray(), "Bob"u8.ToArray(), 16)));
    }

    private static JsonElement Node => Json(Encoding.UTF8.GetString(Vector("node-jwe/node.json")));

    [Theory]
    [InlineData("plain")]
    [InlineData("withParties")]
    [InlineData("empty")]
    public void Decrypts_what_node_encrypted(string name)
    {
        var expected = name == "empty" ? "" : Node.GetProperty("plaintext").GetString();
        var actual = AnswerEncryption.Decrypt(Node.GetProperty("privateKey").GetBytesFromBase64(), "made-by-node", Node.GetProperty(name).GetString()!, Max);
        Assert.Equal(expected, Encoding.UTF8.GetString(actual));
    }

    [Fact]
    public void Agrees_with_node_on_the_thumbprint() =>
        Assert.Equal(Node.GetProperty("thumbprint").GetString(), Base64Url.Encode(AnswerEncryption.Thumbprint(Node.GetProperty("jwk"))));

    /// <summary>Also makes the file that "node jwe.mjs check" decrypts, if asked to.</summary>
    [Fact]
    public void Still_reads_the_answer_that_node_decrypted()
    {
        if (Environment.GetEnvironmentVariable("BAREPROOF_JWE_OUT") is { } folder)
        {
            const string text = """{"vp_token":{"proof":["made by us"]},"state":"…"}""";
            File.WriteAllText(Path.Combine(folder, "ours.json"), new JsonObject
            {
                ["jwk"] = Key.PublicJwk.DeepClone(), ["plaintext"] = text,
                ["thumbprint"] = Base64Url.Encode(AnswerEncryption.Thumbprint(Json(Key.PublicJwk))),
                ["privateKey"] = Convert.ToBase64String(Key.PrivateKeyPkcs8), // A test key. Never use it.
                ["jwe"] = AnswerEncryption.Encrypt(Json(Key.PublicJwk), Encoding.UTF8.GetBytes(text)),
            }.ToJsonString() + "\n");
        }
        var ours = Json(Encoding.UTF8.GetString(Vector("node-jwe/ours.json")));
        var plaintext = AnswerEncryption.Decrypt(ours.GetProperty("privateKey").GetBytesFromBase64(), ours.GetProperty("jwk").GetProperty("kid").GetString()!,
            ours.GetProperty("jwe").GetString()!, Max);
        Assert.Equal(ours.GetProperty("plaintext").GetString(), Encoding.UTF8.GetString(plaintext));
    }

    [Fact]
    public void The_thumbprint_covers_only_the_key_itself()
    {
        // The exact text RFC 7638 section 3 asks for: required members, in alphabetical order, with no spaces.
        var expected = SHA256.HashData(Encoding.ASCII.GetBytes(
            """{"crv":"P-256","kty":"EC","x":"weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ","y":"e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck"}"""));
        Assert.Equal(expected, AnswerEncryption.Thumbprint(Json(Bob)));
        var other = JsonNode.Parse(Bob)!.AsObject();
        other["kid"] = "x";
        other["use"] = "enc";
        Assert.Equal(expected, AnswerEncryption.Thumbprint(Json(other)));
        Assert.NotEqual(expected, AnswerEncryption.Thumbprint(Json(Alice)));
    }

    [Theory]
    [InlineData("alg", "\"ECDH-ES+A256KW\"")]
    [InlineData("alg", "\"dir\"")]
    [InlineData("alg", "\"ecdh-es\"")]
    [InlineData("alg", "null")]
    [InlineData("alg", null)]
    [InlineData("enc", "\"A128GCM\"")]
    [InlineData("enc", "\"A256CBC-HS512\"")]
    [InlineData("enc", "[\"A256GCM\"]")]
    [InlineData("enc", null)]
    [InlineData("kid", "\"other\"")]
    [InlineData("kid", "1")]
    [InlineData("kid", null)]
    [InlineData("zip", "\"DEF\"")]
    [InlineData("zip", "null")]
    [InlineData("crit", "[\"exp\"]")]
    [InlineData("crit", "[]")]
    [InlineData("crit", "null")]
    [InlineData("epk", null)]
    [InlineData("epk", "\"x\"")]
    [InlineData("epk", "{}")]
    [InlineData("apu", "1")]
    [InlineData("apu", "null")]
    [InlineData("apu", "\"QQ==\"")]
    [InlineData("apv", "1")]
    [InlineData("apv", "\"A\"")]
    public void Refuses_a_bad_header(string name, string? value) => AssertHeaderRefused(header =>
    {
        header.Remove(name);
        if (value is not null) header[name] = JsonNode.Parse(value);
    });

    [Fact]
    public void Ignores_an_unknown_header_and_uses_the_party_names()
    {
        Assert.Equal(Plaintext, Decrypt(Seal(h => h["cty"] = "json")));
        Assert.Equal(Plaintext, Decrypt(Seal(h => h["apu"] = "QWxpY2U")));
        Assert.Equal(Plaintext, Decrypt(Seal(h => { h["apu"] = "QWxpY2U"; h["apv"] = "Qm9i"; })));
        // A party name belongs to its own place.
        Assert.NotEqual(AnswerEncryption.DeriveKey(Z, "A256GCM", [1], [], 32), AnswerEncryption.DeriveKey(Z, "A256GCM", [], [1], 32));
    }

    /// <summary>Ways to spoil a public key. Each must fail for a recipient's key and for an ephemeral one.</summary>
    public static TheoryData<string, string?> BadKeys => new()
    {
        { "kty", "\"AKP\"" }, { "kty", "\"ec\"" }, { "kty", null },
        { "crv", "\"P-384\"" }, { "crv", "\"secp256k1\"" }, { "crv", null },
        { "x", null }, { "y", null }, { "x", "1" },
        { "x", $"\"{Base64Url.Encode(new byte[31])}\"" }, { "y", $"\"{Base64Url.Encode(new byte[33])}\"" }, { "x", "\"\"" },
        { "x", $"\"{Base64Url.Encode(new byte[32])}\"" }, // Not on the curve.
        { "y", $"\"{Base64Url.Encode([.. Enumerable.Repeat((byte)255, 32)])}\"" }, // Larger than the field.
        { "d", "\"AAAA\"" }, { "d", "null" },
    };

    private static JsonObject Spoil(JsonNode key, string name, string? value)
    {
        var jwk = key.DeepClone().AsObject();
        jwk.Remove(name);
        if (value is not null) jwk[name] = JsonNode.Parse(value);
        return jwk;
    }

    [Theory]
    [MemberData(nameof(BadKeys))]
    public void Refuses_a_bad_public_key(string name, string? value)
    {
        var jwk = Json(Spoil(Key.PublicJwk, name, value));
        Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Encrypt(jwk, Plaintext));
        Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Thumbprint(jwk));
        AssertHeaderRefused(h => h["epk"] = Spoil(h["epk"]!, name, value));
    }

    [Fact]
    public void Refuses_a_key_that_is_not_an_object() =>
        Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Thumbprint(Json("""{"a":[1]}""").GetProperty("a")));

    [Theory]
    [InlineData("alg", null)]
    [InlineData("alg", "\"ECDH-ES+A128KW\"")]
    [InlineData("use", "\"sig\"")]
    [InlineData("use", "1")]
    [InlineData("kid", null)]
    [InlineData("kid", "\"\"")]
    [InlineData("kid", "7")]
    public void Refuses_to_encrypt_to_a_key_for_something_else(string name, string? value)
    {
        AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext); // The control.
        Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Encrypt(Json(Spoil(Key.PublicJwk, name, value)), Plaintext));
    }

    [Fact]
    public void A_key_need_not_state_its_use() => AnswerEncryption.Encrypt(Json(Spoil(Key.PublicJwk, "use", null)), Plaintext);

    /// <summary>The same point written another way would have another thumbprint.</summary>
    [Fact]
    public void Refuses_a_coordinate_with_an_added_zero()
    {
        foreach (var name in new[] { "x", "y" })
        {
            var longer = Base64Url.Encode([0, .. Base64Url.Decode((string)Key.PublicJwk[name]!)]);
            var jwk = Json(Spoil(Key.PublicJwk, name, $"\"{longer}\""));
            Assert.Contains("32 bytes", Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Thumbprint(jwk)).Message);
        }
    }

    /// <summary>The classic attack: points on other curves reveal the private key a little at a time.</summary>
    [Fact]
    public void Refuses_points_that_are_not_on_the_curve()
    {
        var x = Base64Url.Decode((string)Key.PublicJwk["x"]!);
        var y = Base64Url.Decode((string)Key.PublicJwk["y"]!);
        for (var bit = 0; bit < 256; bit += 5)
        {
            foreach (var (name, value) in new[] { ("x", Flip(x, bit / 8, bit % 8)), ("y", Flip(y, bit / 8, bit % 8)) })
            {
                var jwk = Json(Spoil(Key.PublicJwk, name, $"\"{Base64Url.Encode(value)}\""));
                Assert.Equal("The key is not on the curve.", Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Thumbprint(jwk)).Message);
                Assert.Throws<MalformedJoseException>(() => AnswerEncryption.Encrypt(jwk, Plaintext));
                AssertRefused(Seal(h => h["epk"] = JsonNode.Parse(jwk.GetRawText())));
            }
        }
    }

    [Fact]
    public void Refuses_an_encrypted_key()
    {
        Assert.Equal(Plaintext, Decrypt(Seal(_ => { }, encryptedKey: ""))); // The control.
        AssertRefused(Seal(_ => { }, encryptedKey: "AAAA"));
    }

    [Theory]
    [InlineData(12, 12)] // A valid tag, but shorter than we allow.
    [InlineData(12, 15)]
    [InlineData(0, 16)]
    [InlineData(11, 16)]
    [InlineData(13, 16)]
    public void Refuses_a_nonce_or_tag_of_another_size(int nonceSize, int tagSize) => AssertRefused(Seal(_ => { }, null, nonceSize, tagSize));

    [Fact]
    public void Refuses_a_missing_or_extra_part()
    {
        var jwe = Seal(_ => { });
        var parts = jwe.Split('.');
        AssertRefused(jwe + ".");
        AssertRefused("." + jwe);
        AssertRefused(string.Join('.', parts[..4]));
        AssertRefused(string.Join('.', parts[1..]));
        AssertRefused("");
        AssertRefused("....");
        AssertRefused(new string('.', Max));
        AssertRefused((string)null!);
    }

    [Fact]
    public void Limits_the_size()
    {
        var jwe = Seal(_ => { });
        Assert.Equal(Plaintext, Decrypt(jwe, jwe.Length + 1));
        Assert.Equal(Plaintext, Decrypt(jwe, jwe.Length));
        AssertRefused(jwe, jwe.Length - 1);
    }

    [Fact]
    public void Applies_the_json_rules_to_the_header()
    {
        var parts = Seal(_ => { }).Split('.');
        var header = Encoding.UTF8.GetString(Base64Url.Decode(parts[0]));
        foreach (var bad in new[] { header.Replace("""{"alg":""", """{"alg":"ECDH-ES","alg":"""), header + " {}", "[]", "" })
            AssertRefused($"{Base64Url.Encode(Encoding.UTF8.GetBytes(bad))}..{parts[2]}.{parts[3]}.{parts[4]}");
    }

    [Fact]
    public void Refuses_every_changed_bit()
    {
        var parts = AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext).Split('.');
        foreach (var part in new[] { 0, 2, 3, 4 })
        {
            var data = Base64Url.Decode(parts[part]);
            for (var bit = 0; bit < data.Length * 8; bit++)
            {
                string[] changed = [.. parts];
                changed[part] = Base64Url.Encode(Flip(data, bit / 8, bit % 8));
                AssertRefused(string.Join('.', changed));
            }
        }
    }

    [Fact]
    public void Refuses_every_truncation_and_added_text()
    {
        var jwe = AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext);
        for (var length = 0; length < jwe.Length; length++) AssertRefused(jwe[..length]);
        foreach (var extra in new[] { "A", "AAAA", "=", " ", "\n", "é" })
        {
            AssertRefused(jwe + extra);
            AssertRefused(extra + jwe);
        }
    }

    [Fact]
    public void Parts_of_two_answers_do_not_mix()
    {
        var (one, two) = (Seal(_ => { }).Split('.'), AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext).Split('.'));
        foreach (var part in new[] { 0, 2, 3, 4 })
        {
            string[] mixed = [.. one];
            mixed[part] = two[part];
            AssertRefused(string.Join('.', mixed));
        }
    }

    [Fact]
    public void Refuses_the_wrong_private_key()
    {
        var jwe = AnswerEncryption.Encrypt(Json(Key.PublicJwk), Plaintext);
        using var p384 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        foreach (var key in new[] { AnswerEncryption.CreateKey().PrivateKeyPkcs8, p384.ExportPkcs8PrivateKey(), [], new byte[100], null! })
            AssertRefused(() => AnswerEncryption.Decrypt(key, KeyId, jwe, Max));
        AssertRefused(() => AnswerEncryption.Decrypt(Key.PrivateKeyPkcs8, null!, jwe, Max));
        AssertRefused(() => AnswerEncryption.Decrypt(Key.PrivateKeyPkcs8, null!, Seal(h => h.Remove("kid")), Max)); // Two missing IDs do not match.
    }

    [Fact]
    public void Random_text_causes_no_other_error()
    {
        var random = new Random(1);
        for (var i = 0; i < 2000; i++)
        {
            var parts = Enumerable.Range(0, 5).Select(p => p == 1 ? "" : Base64Url.Encode(RandomBytes(random, random.Next(60))));
            AssertRefused(string.Join('.', parts));
        }

        static byte[] RandomBytes(Random random, int size)
        {
            var data = new byte[size];
            random.NextBytes(data);
            return data;
        }
    }
}
