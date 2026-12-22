using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

/// <summary>Every truncation, a changed bit in every byte, and random damage. Nothing may pass or fail in an unexpected way.</summary>
public class DamageTests
{
    private static readonly byte[] Credential = new CredentialBuilder().Build();
    private static readonly byte[] Response = new ResponseBuilder().Build();
    private static readonly string Jwt = SignedJwt.CreateAsync(Issuer, "test+jwt", new() { ["jwk"] = "x" }, new() { ["nonce"] = "abc", ["iat"] = 1 }).Result;

    /// <summary>True if every check passes. Any exception other than the documented ones fails the test.</summary>
    private static bool AcceptsCredential(byte[] data)
    {
        try
        {
            var credential = IssuerSigned.Parse(data);
            var verified = credential.VerifyIssuer(); // Must not throw, even if the profile check would refuse it.
            return credential.RequireProfile() == MdocClaim.AgeOver18 && verified;
        }
        catch (Exception e) when (e is MalformedMdocException or ProfileViolationException) { return false; }
    }

    private static bool AcceptsResponse(byte[] data)
    {
        try
        {
            var response = DeviceResponse.Parse(data);
            var verified = response.VerifyDevice(ResponseBuilder.Transcript) & response.IssuerSigned.VerifyIssuer();
            return response.RequireProfile() == MdocClaim.AgeOver18 && verified;
        }
        catch (Exception e) when (e is MalformedMdocException or ProfileViolationException) { return false; }
    }

    private static bool AcceptsJwt(string text)
    {
        try { return SignedJwt.Parse(text, "test+jwt", 10_000).Verify(Issuer.PublicKey); }
        catch (MalformedJoseException) { return false; }
    }

    private static bool AcceptsCertificate(byte[] data)
    {
        try { return Certificates.Read(data) is not null; }
        catch (FormatException) { return false; }
    }

    [Fact]
    public void Undamaged_messages_pass()
    {
        Assert.True(AcceptsCredential(Credential));
        Assert.True(AcceptsResponse(Response));
        Assert.True(AcceptsJwt(Jwt));
        Assert.True(AcceptsCertificate(IssuerCertificate));
    }

    [Fact]
    public void Every_truncation_is_malformed()
    {
        Parallel.For(0, Credential.Length, n => Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(Credential.AsMemory(0, n))));
        Parallel.For(0, Response.Length, n => Assert.Throws<MalformedMdocException>(() => DeviceResponse.Parse(Response.AsMemory(0, n))));
        Parallel.For(0, IssuerCertificate.Length, n => Assert.Throws<FormatException>(() => Certificates.Read(IssuerCertificate[..n])));
        Parallel.For(0, Jwt.Length, n => Assert.False(AcceptsJwt(Jwt[..n]), $"length {n}"));
    }

    [Fact]
    public void A_changed_bit_in_any_byte_of_a_credential_is_refused() =>
        Parallel.For(0, Credential.Length, i => Assert.False(AcceptsCredential(Flip(Credential, i, i % 8)), $"byte {i}"));

    [Fact]
    public void A_changed_bit_in_any_byte_of_a_response_is_refused() =>
        Parallel.For(0, Response.Length, i => Assert.False(AcceptsResponse(Flip(Response, i, (i + 3) % 8)), $"byte {i}"));

    [Fact]
    public void A_changed_bit_in_any_byte_of_a_certificate_is_refused() =>
        Parallel.For(0, IssuerCertificate.Length, i => Assert.False(AcceptsCertificate(Flip(IssuerCertificate, i, i % 8)), $"byte {i}"));

    [Fact]
    public void Another_character_anywhere_in_a_jwt_is_refused() => Parallel.For(0, Jwt.Length, i =>
    {
        foreach (var other in new[] { Jwt[i] == 'A' ? 'B' : 'A', (char)(Jwt[i] ^ 1), '=', ' ' })
            Assert.False(AcceptsJwt($"{Jwt[..i]}{other}{Jwt[(i + 1)..]}"), $"character {i}");
    });

    [Fact]
    public void Random_data_is_malformed()
    {
        var random = new Random(1);
        for (var i = 0; i < 15_000; i++)
        {
            var data = new byte[random.Next(300)];
            random.NextBytes(data);
            if (data.Length > 0 && i % 2 == 0) data[0] = (byte)(0xa1 + random.Next(3)); // Starts like a map, to get further in.
            Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(data));
            Assert.Throws<MalformedMdocException>(() => DeviceResponse.Parse(data));
        }
    }

    [Fact]
    public void Random_damage_is_refused() => Parallel.For(0, 6_000, seed =>
    {
        var random = new Random(seed);
        Assert.False(AcceptsCredential(Damage(Credential, random)), $"credential, seed {seed}");
        Assert.False(AcceptsResponse(Damage(Response, random)), $"response, seed {seed}");
    });

    /// <summary>Overwrites, inserts, deletes or repeats a few bytes, mostly outside the long keys and signatures.</summary>
    private static byte[] Damage(byte[] original, Random random)
    {
        var data = original.ToList();
        do
        {
            for (var edits = random.Next(1, 4); edits > 0; edits--)
            {
                // Structure sits in short runs, so half of the edits aim near text such as field names.
                var at = random.Next(data.Count);
                if (random.Next(2) == 0) while (at < data.Count - 4 && !data.Skip(at).Take(4).All(b => b is >= (byte)'a' and <= (byte)'z')) at++;
                var size = Math.Min(random.Next(1, 5), data.Count - at);
                switch (random.Next(4))
                {
                    case 0: data[at] = (byte)random.Next(256); break;
                    case 1: data.Insert(at, (byte)random.Next(256)); break;
                    case 2: data.RemoveRange(at, size); break;
                    default: data.InsertRange(at, data.GetRange(at, size)); break;
                }
            }
        } while (data.SequenceEqual(original));
        return [.. data];
    }
}
