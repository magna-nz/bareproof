using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class Base64UrlTests
{
    // RFC 4648 section 10, without padding, and the two characters that differ from base64.
    [Theory]
    [InlineData("", "")]
    [InlineData("66", "Zg")]
    [InlineData("666f", "Zm8")]
    [InlineData("666f6f", "Zm9v")]
    [InlineData("666f6f62", "Zm9vYg")]
    [InlineData("fbffbf", "-_-_")]
    public void Matches_the_standard(string hex, string text)
    {
        Assert.Equal(text, Base64Url.Encode(Convert.FromHexString(hex)));
        Assert.Equal(Convert.FromHexString(hex), Base64Url.Decode(text));
    }

    [Theory]
    [InlineData("Zg==")] [InlineData("Zg=")] [InlineData("Zm8=")] [InlineData("=")] // Padding
    [InlineData("+/+/")] [InlineData("Zm9v+g")] // Ordinary base64
    [InlineData(" Zg")] [InlineData("Zg ")] [InlineData("Zm 9v")] [InlineData("Zm9v\n")] [InlineData("\tZg")] // Spaces
    [InlineData("Z")] [InlineData("Zm9vY")] // Impossible lengths
    [InlineData("Zh")] [InlineData("Zm9")] // Stray low bits: also decode to "f" and "fo" if allowed
    [InlineData("Zm9.")] [InlineData("Zmé")] [InlineData("Zm9\0")] [InlineData(null)]
    public void Refuses_anything_else(string? text) => Assert.Throws<MalformedJoseException>(() => Base64Url.Decode(text!));

    [Fact]
    public void Every_value_has_exactly_one_text()
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var accepted = 0;
        foreach (var a in alphabet)
            foreach (var b in alphabet)
                try { Base64Url.Decode($"{a}{b}"); accepted++; } catch (MalformedJoseException) { }
        Assert.Equal(256, accepted);
    }
}

public class StrictJsonTests
{
    private static JsonElement Parse(string json, int max = 10_000) => StrictJson.ParseObject(Encoding.UTF8.GetBytes(json), max);

    [Fact]
    public void Reads_an_object_and_keeps_unknown_fields()
    {
        var json = Parse(""" {"a":1,"b":[{"c":"ü \u00fc \ud83d\ude00"}],"unknown":null} """);
        Assert.Equal(1, json.GetProperty("a").GetInt32());
        Assert.Equal("ü ü 😀", json.GetProperty("b")[0].GetProperty("c").GetString());
        Assert.Equal(JsonValueKind.Null, json.GetProperty("unknown").ValueKind);
        Parse("{}");
        Parse("""{"a":{"x":1},"b":{"x":1}}"""); // The same name in different objects is fine.
        Parse("""{"a":1,"A":2}""");
    }

    [Theory]
    [InlineData("""{"a":1,"a":2}""")]
    [InlineData("""{"a":1,"a":1}""")]
    [InlineData("""{"a":1,"\u0061":2}""")] // The same name, written differently.
    [InlineData("""{"x":{"a":1,"b":2,"a":3}}""")]
    [InlineData("""{"x":[{"a":1,"a":3}]}""")]
    public void Refuses_duplicate_names(string json) => Assert.Throws<MalformedJoseException>(() => Parse(json));

    [Theory]
    [InlineData("{} x")] [InlineData("{}{}")] [InlineData("{},")] [InlineData("{}\0")] // Trailing content
    [InlineData("")] [InlineData(" ")] [InlineData("[]")] [InlineData("1")] [InlineData("null")] [InlineData("\"a\"")] // Not an object
    [InlineData("""{"a":1,}""")] [InlineData("""{"a":[1,]}""")] [InlineData("""{/**/}""")] [InlineData("{}//x")] [InlineData("{'a':1}")] [InlineData("{a:1}")]
    [InlineData("""{"a":01}""")] [InlineData("""{"a":NaN}""")] [InlineData("""{"a":"b""")] [InlineData("{\"a\":\"\n\"}")] [InlineData("\ufeff{}")]
    public void Refuses_bad_json(string json) => Assert.Throws<MalformedJoseException>(() => Parse(json));

    [Theory]
    [InlineData("""{"a":"\ud800"}""")]
    [InlineData("""{"a":"\udc00\ud800"}""")]
    [InlineData("""{"a":["\ud800"]}""")]
    [InlineData("""{"\ud800":1}""")]
    [InlineData("""{"x":{"\ud800":1}}""")]
    [InlineData("""{"\ud800":1,"\ud800":2}""")]
    public void Refuses_half_a_surrogate_pair_so_that_reading_cannot_throw_later(string json) =>
        Assert.Throws<MalformedJoseException>(() => Parse(json));

    [Fact]
    public void Refuses_invalid_utf8()
    {
        StrictJson.ParseObject([(byte)'{', (byte)'"', (byte)'a', (byte)'"', (byte)':', (byte)'"', 0xc3, 0xbc, (byte)'"', (byte)'}'], 100);
        foreach (var bad in new byte[][] { [0xff], [0xc3], [0xc0, 0x80], [0xed, 0xa0, 0x80] })
        {
            Assert.Throws<MalformedJoseException>(() => StrictJson.ParseObject([.. "{\"a\":\""u8, .. bad, .. "\"}"u8], 100));
            Assert.Throws<MalformedJoseException>(() => StrictJson.ParseObject([.. "{\""u8, .. bad, .. "\":1}"u8], 100));
        }
    }

    [Fact]
    public void Nests_16_deep_but_not_17()
    {
        static string Nested(int levels) => """{"a":""" + new string('[', levels - 1) + new string(']', levels - 1) + "}";
        Parse(Nested(16));
        Assert.Throws<MalformedJoseException>(() => Parse(Nested(17)));
        Assert.Throws<MalformedJoseException>(() => Parse(Nested(100_000), int.MaxValue));
        Assert.Throws<MalformedJoseException>(() => Parse(string.Concat(Enumerable.Repeat("""{"a":""", 17)) + "1" + new string('}', 17)));
    }

    [Fact]
    public void Limits_the_size_in_bytes()
    {
        const string json = """{"a":"ü"}"""; // 10 bytes, 9 characters
        Parse(json, 10);
        Assert.Throws<MalformedJoseException>(() => Parse(json, 9));
    }

    [Fact]
    public void Random_data_and_damage_cause_no_other_error()
    {
        var good = Encoding.UTF8.GetBytes("""{"a":[1,-2.5e3,true,null,"\ud83d\ude00\n"],"b":{"c":"ü"}}""");
        var random = new Random(1);
        for (var i = 0; i < 15_000; i++)
        {
            byte[] data = [.. good];
            if (i % 5 == 0) random.NextBytes(data);
            else for (var n = 0; n < 1 + i % 3; n++) data[random.Next(data.Length)] = (byte)random.Next(256);
            try { StrictJson.ParseObject(data, 1000).GetRawText(); } catch (MalformedJoseException) { }
        }
        for (var n = 0; n < good.Length; n++) Assert.Throws<MalformedJoseException>(() => StrictJson.ParseObject(good.AsSpan(0, n), 1000));
    }
}

public class JwkTests
{
    private static readonly JsonElement Rfc = JsonDocument.Parse(Vector("rfc9964-jose.json")).RootElement;
    private static readonly byte[] RfcKey = Convert.FromHexString(Rfc.GetProperty("raw_public_key").GetString()!);

    private static JsonElement Element(JsonNode? node) => JsonDocument.Parse(node?.ToJsonString() ?? "null").RootElement;

    [Fact]
    public void Matches_the_rfc_9964_key()
    {
        var expected = Rfc.GetProperty("jwk");
        var written = Jwk.FromPublicKey(RfcKey);
        Assert.Equal(["kty", "alg", "pub"], written.Select(p => p.Key));
        foreach (var name in new[] { "kty", "alg", "pub" }) Assert.Equal(expected.GetProperty(name).GetString(), written[name]!.GetValue<string>());
        Assert.Equal(RfcKey, Jwk.ToPublicKey(Element(written)));

        // The published example includes the private key, so it is refused until that is taken out. Its kid is ignored.
        Assert.Throws<MalformedJoseException>(() => Jwk.ToPublicKey(expected));
        var publicOnly = JsonNode.Parse(expected.GetRawText())!.AsObject();
        publicOnly.Remove("priv");
        Assert.True(publicOnly.ContainsKey("kid"));
        Assert.Equal(RfcKey, Jwk.ToPublicKey(Element(publicOnly)));
    }

    [Fact]
    public void Matches_the_rfc_9964_thumbprint() =>
        Assert.Equal(Rfc.GetProperty("jwk").GetProperty("kid").GetString(), Base64Url.Encode(Jwk.Thumbprint(RfcKey)));

    public static TheoryData<string, string?> BadFields => new()
    {
        { "kty", null }, { "kty", "\"EC\"" }, { "kty", "\"akp\"" }, { "kty", "7" }, { "kty", "null" },
        { "alg", null }, { "alg", "\"ML-DSA-44\"" }, { "alg", "\"ml-dsa-65\"" }, { "alg", "\"ES256\"" }, { "alg", "-49" }, { "alg", "\"\\ud800\"" },
        { "pub", null }, { "pub", "\"\"" }, { "pub", "\"AAAA\"" }, { "pub", "\"!\"" }, { "pub", "1" }, { "pub", "[]" }, { "pub", "\"\\ud800\"" },
        { "priv", "\"AAAA\"" }, { "priv", "null" }, { "priv", "\"\"" }, { "\\u0070riv", "1" },
    };

    [Theory]
    [MemberData(nameof(BadFields))]
    public void Refuses_a_bad_field(string name, string? value)
    {
        var fields = Jwk.FromPublicKey(Issuer.PublicKey).ToDictionary(p => p.Key, p => p.Value!.ToJsonString());
        string Json() => "{" + string.Join(",", fields.Select(f => $"\"{f.Key}\":{f.Value}")) + "}";
        Assert.Equal(Issuer.PublicKey, Jwk.ToPublicKey(JsonDocument.Parse(Json()).RootElement));

        if (value is null) fields.Remove(name);
        else fields[name] = value;
        Assert.Throws<MalformedJoseException>(() => Jwk.ToPublicKey(JsonDocument.Parse(Json()).RootElement));
    }

    [Theory]
    [InlineData(1951)]
    [InlineData(1953)]
    public void Refuses_a_key_of_the_wrong_size(int size)
    {
        var json = Jwk.FromPublicKey(Issuer.PublicKey);
        json["pub"] = Base64Url.Encode(new byte[size]);
        Assert.Throws<MalformedJoseException>(() => Jwk.ToPublicKey(Element(json)));
        Assert.Throws<ArgumentException>(() => Jwk.FromPublicKey(new byte[size]));
        Assert.Throws<ArgumentException>(() => Jwk.Thumbprint(new byte[size]));
    }

    [Fact]
    public void Refuses_anything_but_an_object()
    {
        Assert.Throws<MalformedJoseException>(() => Jwk.ToPublicKey(default));
        foreach (var json in new[] { "null", "1", "\"a\"", "[]", "{}" })
            Assert.Throws<MalformedJoseException>(() => Jwk.ToPublicKey(JsonDocument.Parse(json).RootElement));
    }
}

public class SignedJwtTests
{
    private const string Type = "dpop+jwt";
    private const int Max = 20_000;

    private static string Part(string json) => Base64Url.Encode(Encoding.UTF8.GetBytes(json));

    /// <summary>Signs any header and claims, so that only the check under test can refuse them.</summary>
    private static string Sign(string header, string claims = "{}")
    {
        var text = $"{Part(header)}.{Part(claims)}";
        return $"{text}.{Base64Url.Encode(MlDsa.Sign(IssuerSeed, Encoding.ASCII.GetBytes(text)))}";
    }

    [Fact]
    public async Task Creates_reads_and_verifies()
    {
        var extra = new JsonObject { ["jwk"] = Jwk.FromPublicKey(Issuer.PublicKey) };
        var claims = new JsonObject { ["nonce"] = "ü+/", ["iat"] = 1766300000 };
        var text = await SignedJwt.CreateAsync(Issuer, Type, extra, claims);
        var jwt = SignedJwt.Parse(text, Type, text.Length);

        Assert.True(jwt.Verify(Issuer.PublicKey));
        Assert.Equal(Type, jwt.Header.GetProperty("typ").GetString());
        Assert.Equal("ML-DSA-65", jwt.Header.GetProperty("alg").GetString());
        Assert.Equal(Issuer.PublicKey, Jwk.ToPublicKey(jwt.Header.GetProperty("jwk")));
        Assert.Equal("ü+/", jwt.Claims.GetProperty("nonce").GetString());
        Assert.Equal(1766300000, jwt.Claims.GetProperty("iat").GetInt64());

        Assert.Equal(["jwk"], extra.Select(p => p.Key)); // The caller's objects are left alone.
        Assert.Throws<MalformedJoseException>(() => SignedJwt.Parse(text, Type, text.Length - 1));
    }

    [Fact]
    public async Task The_extra_header_cannot_replace_the_type_or_algorithm()
    {
        var text = await SignedJwt.CreateAsync(Issuer, Type, new() { ["alg"] = "none", ["typ"] = "other" }, []);
        Assert.True(SignedJwt.Parse(text, Type, Max).Verify(Issuer.PublicKey));
    }

    [Fact]
    public async Task Verifies_only_with_the_right_key_and_never_throws()
    {
        var jwt = SignedJwt.Parse(await SignedJwt.CreateAsync(Issuer, Type, [], []), Type, Max);
        Assert.True(jwt.Verify(Issuer.PublicKey));
        Assert.False(jwt.Verify(Device.PublicKey));
        Assert.False(jwt.Verify([]));
        Assert.False(jwt.Verify(null!));
    }

    [Fact]
    public void Verifies_the_text_as_received()
    {
        // Spaces and field order that we would never write.
        var jwt = SignedJwt.Parse(Sign("""{ "typ" : "dpop+jwt",  "alg":"ML-DSA-65" }""", """{ "b":1, "a" : 2 }"""), Type, Max);
        Assert.True(jwt.Verify(Issuer.PublicKey));
    }

    /// <summary>Its payload is plain text, so it is not a JWT. It still proves our signing input and encoding are right.</summary>
    [Fact]
    public void Matches_the_rfc_9964_jws()
    {
        var vector = JsonDocument.Parse(Vector("rfc9964-jose.json")).RootElement;
        var parts = vector.GetProperty("jws").GetString()!.Split('.');
        var key = Convert.FromHexString(vector.GetProperty("raw_public_key").GetString()!);
        var signedText = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        Assert.Equal(vector.GetProperty("raw_to_be_signed").GetString(), Convert.ToHexStringLower(signedText));
        Assert.True(MlDsa.Verify(key, signedText, Base64Url.Decode(parts[2])));
        Assert.Equal("ML-DSA-65", StrictJson.ParseObject(Base64Url.Decode(parts[0]), Max).GetProperty("alg").GetString());
    }

    private static void AssertRefused(string jwt)
    {
        Assert.True(SignedJwt.Parse(Sign("""{"typ":"dpop+jwt","alg":"ML-DSA-65"}"""), Type, Max).Verify(Issuer.PublicKey)); // The control.
        Assert.Throws<MalformedJoseException>(() => SignedJwt.Parse(jwt, Type, Max));
    }

    [Theory]
    [InlineData("""{"typ":"dpop+jwt"}""")]
    [InlineData("""{"typ":"dpop+jwt","alg":"none"}""")]
    [InlineData("""{"typ":"dpop+jwt","alg":"ES256"}""")]
    [InlineData("""{"typ":"dpop+jwt","alg":"ML-DSA-44"}""")]
    [InlineData("""{"typ":"dpop+jwt","alg":"ml-dsa-65"}""")]
    [InlineData("""{"typ":"dpop+jwt","alg":-49}""")]
    public void Refuses_another_algorithm(string header) => AssertRefused(Sign(header));

    [Theory]
    [InlineData("""{"alg":"ML-DSA-65"}""")]
    [InlineData("""{"alg":"ML-DSA-65","typ":"JWT"}""")]
    [InlineData("""{"alg":"ML-DSA-65","typ":"DPOP+JWT"}""")]
    [InlineData("""{"alg":"ML-DSA-65","typ":"application/dpop+jwt"}""")]
    [InlineData("""{"alg":"ML-DSA-65","typ":"dpop+jwt "}""")]
    [InlineData("""{"alg":"ML-DSA-65","typ":["dpop+jwt"]}""")]
    public void Refuses_another_type(string header) => AssertRefused(Sign(header));

    [Theory]
    [InlineData("""["exp"]""")]
    [InlineData("[]")]
    [InlineData("null")]
    public void Refuses_crit(string crit) => AssertRefused(Sign($$"""{"typ":"dpop+jwt","alg":"ML-DSA-65","crit":{{crit}}}"""));

    [Fact]
    public void Applies_the_json_rules_to_both_parts()
    {
        AssertRefused(Sign("""{"typ":"dpop+jwt","alg":"none","alg":"ML-DSA-65"}"""));
        AssertRefused(Sign("""{"typ":"dpop+jwt","alg":"ML-DSA-65"}""", """{"a":1,"a":2}"""));
        AssertRefused(Sign("[]"));
        AssertRefused(Sign("""{"typ":"dpop+jwt","alg":"ML-DSA-65"}""", "[]"));
        AssertRefused(Sign("""{"typ":"dpop+jwt","alg":"ML-DSA-65"}""", "text"));
    }

    [Fact]
    public void Needs_exactly_three_parts()
    {
        var good = Sign("""{"typ":"dpop+jwt","alg":"ML-DSA-65"}""");
        AssertRefused(good + ".");
        AssertRefused(good + ".AAAA");
        AssertRefused("." + good);
        AssertRefused(good[..good.LastIndexOf('.')]);
        AssertRefused(good + "=");
        AssertRefused(good + "\n");
        AssertRefused("");
        AssertRefused("..");
        AssertRefused(new string('.', Max));
        AssertRefused(null!);
    }

    [Fact]
    public void An_unsigned_jwt_does_not_verify()
    {
        var good = Sign("""{"typ":"dpop+jwt","alg":"ML-DSA-65"}""");
        Assert.False(SignedJwt.Parse(good[..(good.LastIndexOf('.') + 1)], Type, Max).Verify(Issuer.PublicKey));
    }

    [Fact]
    public void Random_text_causes_no_other_error()
    {
        const string characters = "ABCabc012-_.=+/ {}\"\u00fc\ud800";
        var random = new Random(1);
        for (var i = 0; i < 15_000; i++)
        {
            var text = string.Concat(Enumerable.Range(0, random.Next(40)).Select(_ => characters[random.Next(characters.Length)]));
            Assert.Throws<MalformedJoseException>(() => SignedJwt.Parse(text, Type, Max));
            Assert.Throws<MalformedJoseException>(() => SignedJwt.Parse($"{Part("{\"typ\":\"dpop+jwt\",\"alg\":\"ML-DSA-65\"}")}.{text}", Type, Max));
        }
    }
}
