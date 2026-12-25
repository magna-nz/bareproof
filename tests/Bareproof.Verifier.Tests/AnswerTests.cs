using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using Bareproof.Verifier.OpenId;
using Bareproof.Verifier.Tests.Support;
using static Bareproof.Core.Tests.Support.Cbor;

namespace Bareproof.Verifier.Tests;

/// <summary>What an answer can prove. Each check is made to fail alone, with everything else valid.</summary>
public class AnswerTests
{
    private readonly Site _site = new();

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_good_proof_says_only_what_was_asked(bool encrypt)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypt };
        var asked = await _site.AskAsync();
        var result = await _site.CompleteAsync(Asked.Code(await asked.SendAsync(await asked.ProveAsync())));
        Assert.True(result.IsValid);
        Assert.True(result.RelayProtected);
        Assert.Equal([new ProvedFact(MdocClaim.AgeOver18, Site.IssuerId)], result.Facts);
        Assert.Equal(["Failure", "Facts", "RelayProtected", "IsValid"], typeof(ProofResult).GetProperties().Select(p => p.Name));
        Assert.Equal(["Claim", "IssuerId"], typeof(ProvedFact).GetProperties().Select(p => p.Name));
    }

    [Fact]
    public async Task A_proof_from_another_device_is_marked()
    {
        var asked = await _site.AskAsync(flow: ProofFlow.OtherDevice);
        var reply = await asked.SendAsync(await asked.ProveAsync());
        Assert.Equal((200, "{}"), (reply.Status, reply.Body));
        var result = await _site.CompleteAsync(null);
        Assert.True(result.IsValid);
        Assert.False(result.RelayProtected);
    }

    [Fact]
    public async Task The_hand_built_answer_is_valid_when_nothing_is_changed() => await CheckAsync(_ => { }, ProofFailure.None);

    public static TheoryData<string, ProofFailure> Changes => new()
    {
        { "inner doctype", ProofFailure.WrongClaim }, { "outer doctype", ProofFailure.WrongClaim }, { "element", ProofFailure.WrongClaim },
        { "value", ProofFailure.ProfileViolation }, { "tracking field", ProofFailure.ProfileViolation }, { "outer field", ProofFailure.ProfileViolation }, { "field order", ProofFailure.ProfileViolation }, { "dates", ProofFailure.ProfileViolation },
        { "issuer key", ProofFailure.InvalidIssuerSignature }, { "issuer signature", ProofFailure.InvalidIssuerSignature }, { "digest", ProofFailure.InvalidIssuerSignature },
        { "device session", ProofFailure.InvalidDeviceSignature }, { "device doctype", ProofFailure.InvalidDeviceSignature }, { "device key", ProofFailure.InvalidDeviceSignature },
        { "missing part", ProofFailure.Malformed },
    };

    [Theory, MemberData(nameof(Changes))]
    public async Task Each_wrong_part_has_its_own_failure(string change, ProofFailure expected) => await CheckAsync(builder =>
    {
        var credential = builder.Credential;
        switch (change)
        {
            case "inner doctype": credential.Mso.Set("docType", Text("eu.europa.ec.av.2")); break;
            case "outer doctype": builder.Document.Set("docType", Text("eu.europa.ec.av.2")); break;
            case "element": credential.Item.Set("elementIdentifier", Text("age_over_16")); break;
            case "value": credential.Item.Set("elementValue", False); break;
            case "tracking field": credential.Mso.Set("status", Int(1)); break;
            case "field order": credential.Item.Reverse(); break;
            case "outer field": builder.Top.Set("tag", Int(1)); break;
            case "dates": credential.Validity.Set("validUntil", Date("2027-01-11T00:00:01Z")); break;
            case "issuer key": credential.Seed = TestKeys.Seed(77); break;
            case "issuer signature": credential.Signature = new byte[3309]; break;
            case "digest": credential.ValueDigests = Map((Text(CredentialBuilder.Type), Map((Int(0), Bytes(new byte[32]))))); break;
            case "device session": builder.Session = ResponseBuilder.Transcript; break;
            case "device doctype": builder.SignedDocType = "eu.europa.ec.av.2"; break;
            case "device key": credential.DeviceKey.Set(-1, Bytes(MlDsa.GetPublicKey(TestKeys.Seed(78)))); break;
            case "missing part": builder.Document.Set("docType", Int(1)); break;
            default: throw new ArgumentException(change);
        }
    }, expected);

    private async Task CheckAsync(Action<ResponseBuilder> change, ProofFailure expected)
    {
        var asked = await _site.AskAsync();
        var builder = new ResponseBuilder { Session = asked.Transcript };
        change(builder);
        await AssertResultAsync(expected, await asked.SendAsync(builder.Build()));
    }

    private async Task AssertResultAsync(ProofFailure expected, ProtocolReply reply, ProofPolicy? policy = null)
    {
        var result = await _site.CompleteAsync(Asked.Code(reply), policy);
        Assert.Equal((expected, expected == ProofFailure.None), (result.Failure, result.IsValid));
        if (!result.IsValid) Assert.Empty(result.Facts);
        Assert.True(result.RelayProtected);
    }

    [Fact]
    public async Task Only_the_exact_certificates_on_the_list_are_trusted()
    {
        // The same key and name, in another certificate.
        var lookalike = await Certificates.CreateIssuerAsync(TestKeys.Issuer, "Test issuer", TestKeys.NotBefore, TestKeys.NotAfter.AddDays(1));
        foreach (var trust in new[] { Site.Trusting(lookalike, MdocClaim.AgeOver18), Site.Trusting(TestKeys.IssuerCertificate, Site.Member), new TrustSnapshot([], []) })
        {
            _site.Trust = trust;
            var asked = await _site.AskAsync();
            await AssertResultAsync(ProofFailure.UntrustedIssuer, await asked.SendAsync(await asked.ProveAsync()));
        }
    }

    [Fact]
    public async Task A_credential_signed_before_a_replacement_started_is_still_accepted()
    {
        var other = await Certificates.CreateIssuerAsync(TestKeys.Site, "Newer", TestKeys.NotBefore.AddDays(7), TestKeys.NotAfter);
        _site.Trust = new([new Core.TrustedIssuer(new IssuerDescription(Site.IssuerId, 2, [other, TestKeys.IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []);
        _site.Clock.Now += TimeSpan.FromDays(8);
        _site.Keys = new([new CertifiedKey(TestKeys.Site, _site.Keys.Keys[0].CertificateDer)], []);
        var asked = await _site.AskAsync();
        await AssertResultAsync(ProofFailure.None, await asked.SendAsync(await asked.ProveAsync()));
    }

    [Fact]
    public async Task Without_a_trust_list_nothing_is_valid()
    {
        foreach (var failure in new Exception[] { new TrustUnavailableException("down"), new HttpRequestException(), new TaskCanceledException() })
        {
            _site.TrustFailure = failure;
            var asked = await _site.AskAsync();
            await AssertResultAsync(ProofFailure.TrustUnavailable, await asked.SendAsync(await asked.ProveAsync()));
        }
    }

    [Theory]
    [InlineData("2026-12-20T23:59:59Z", ProofFailure.NotValidNow)]
    [InlineData("2026-12-21T00:00:00Z", ProofFailure.None)]
    [InlineData("2027-01-10T23:59:59Z", ProofFailure.None)]
    [InlineData("2027-01-11T00:00:00Z", ProofFailure.NotValidNow)]
    public async Task A_credential_works_from_its_first_second_until_its_last(string time, ProofFailure expected)
    {
        // A site certificate that is good for all of these times.
        _site.Keys = new([new CertifiedKey(TestKeys.Site, await Certificates.CreateSiteAsync(TestKeys.Site, "shop.example", TestKeys.NotBefore.AddDays(-7), TestKeys.NotAfter))], []);
        _site.Clock.Now = DateTimeOffset.Parse(time);
        var asked = await _site.AskAsync();
        await AssertResultAsync(expected, await asked.SendAsync(await asked.ProveAsync()));
    }

    private const int ThreeWeeks = 3 * 7 * 86400;

    [Theory]
    [InlineData(1, ThreeWeeks, ProofFailure.NotValidNow)] // Seconds from the date it was signed to the certificate's start and end.
    [InlineData(0, ThreeWeeks, ProofFailure.None)]
    [InlineData(-100, ThreeWeeks, ProofFailure.None)]
    [InlineData(-100, ThreeWeeks - 1, ProofFailure.NotValidNow)]
    [InlineData(-100, 0, ProofFailure.NotValidNow)]
    [InlineData(-100, -1, ProofFailure.NotValidNow)]
    public async Task The_certificate_must_cover_the_whole_life_of_the_credential(int start, int end, ProofFailure expected)
    {
        var certificate = await Certificates.CreateIssuerAsync(TestKeys.Issuer, "x", TestKeys.NotBefore.AddSeconds(start), TestKeys.NotBefore.AddSeconds(end));
        _site.Trust = Site.Trusting(certificate, MdocClaim.AgeOver18);
        await CheckAsync(b => b.Credential.UnprotectedHeaders.Set(33, Bytes(certificate)), expected);
    }

    public static TheoryData<string, ProofFailure> Tokens => new()
    {
        { "null", ProofFailure.Malformed }, { "[]", ProofFailure.Malformed }, { "\"x\"", ProofFailure.Malformed }, { "{}", ProofFailure.WrongClaim },
        { """{"proof":"RESPONSE"}""", ProofFailure.Malformed }, { """{"proof":[]}""", ProofFailure.Malformed }, { """{"proof":[1]}""", ProofFailure.Malformed },
        { """{"proof":["RESPONSE","RESPONSE"]}""", ProofFailure.Malformed }, { """{"proof":["RESPONSE="]}""", ProofFailure.Malformed }, { """{"proof":[""]}""", ProofFailure.Malformed },
        { """{"other":["RESPONSE"]}""", ProofFailure.WrongClaim }, { """{"f0":["RESPONSE"]}""", ProofFailure.WrongClaim }, { """{"proof":["RESPONSE"],"more":["RESPONSE"]}""", ProofFailure.WrongClaim },
        { """{"proof":["RESPONSE"]}""", ProofFailure.None },
    };

    [Theory, MemberData(nameof(Tokens))]
    public async Task The_token_must_have_exactly_the_right_shape(string token, ProofFailure expected)
    {
        foreach (var encrypt in new[] { true, false })
        {
            _site.Options = _site.Options with { EncryptAnswers = encrypt };
            var site = new Site { Options = _site.Options };
            var asked = await site.AskAsync();
            var text = token.Replace("RESPONSE", Base64Url.Encode(await asked.ProveAsync()));
            var form = encrypt
                ? asked.Form(JsonNode.Parse(text))
                : new() { ["state"] = asked.Text("state"), ["vp_token"] = text };
            Assert.Equal(expected, (await site.CompleteAsync(Asked.Code(await asked.PostAsync(form)))).Failure);
        }
    }

    [Fact]
    public async Task Every_changed_bit_and_every_cut_is_refused()
    {
        _site.Options = _site.Options with { EncryptAnswers = false };
        var random = new Random(3);
        var original = await (await _site.AskAsync()).ProveAsync();
        for (var i = 0; i < 400; i++)
        {
            var asked = await _site.AskAsync();
            var response = await asked.ProveAsync(device: TestKeys.Device);
            // Every byte outside the long keys and signatures would take too long. A step that shares no factor with the length reaches all regions.
            var index = (int)(i * 7919L % response.Length);
            response = i % 4 == 3 ? response[..index] : TestKeys.Flip(response, index, random.Next(8));
            Assert.False((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(response)))).IsValid, $"byte {index}");
        }
        Assert.NotEmpty(original);
    }

    [Fact]
    public async Task Random_answers_are_refused()
    {
        var random = new Random(5);
        for (var i = 0; i < 200; i++)
        {
            var bytes = new byte[random.Next(300)];
            random.NextBytes(bytes);
            var asked = await _site.AskAsync();
            Assert.Equal(400, (await asked.PostBytesAsync(bytes)).Status);
            Assert.False((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(bytes)))).IsValid);
        }
    }
}

public class SeveralFactsTests
{
    private static readonly ProofPolicy Both = ProofPolicy.AllOf(MdocClaim.AgeOver18, Site.Member);
    private static readonly ProofPolicy Either = ProofPolicy.AnyOf(Both, ProofPolicy.Require(Site.Resident));
    private readonly Site _site = new();

    private async Task<ProofResult> SendAsync(ProofPolicy policy, Func<Asked, Task<(string, byte[])[]>> make)
    {
        var asked = await _site.AskAsync(policy);
        return await _site.CompleteAsync(Asked.Code(await asked.SendAsync(Asked.Token(await make(asked)))), policy);
    }

    [Fact]
    public async Task Every_fact_of_a_group_is_proved()
    {
        var result = await SendAsync(Both, async a => [("f0", await a.ProveAsync()), ("f1", await a.ProveAsync(Site.Member))]);
        Assert.True(result.IsValid);
        Assert.Equal([MdocClaim.AgeOver18, Site.Member], result.Facts.Select(f => f.Claim));
    }

    [Fact]
    public async Task Either_group_is_enough_and_the_result_says_which()
    {
        var first = await SendAsync(Either, async a => [("f1", await a.ProveAsync(Site.Member)), ("f0", await a.ProveAsync())]);
        Assert.Equal([MdocClaim.AgeOver18, Site.Member], first.Facts.Select(f => f.Claim));
        var second = await SendAsync(Either, async a => [("f2", await a.ProveAsync(Site.Resident))]);
        Assert.Equal([Site.Resident], second.Facts.Select(f => f.Claim));
    }

    [Fact]
    public async Task Part_of_a_group_or_more_than_one_group_is_refused()
    {
        foreach (var ids in new[] { "f0", "f1", "f0 f2", "f0 f1 f2", "proof", "" })
        {
            var result = await SendAsync(Either, async a => await Task.WhenAll(ids.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Select(async id => (id, await a.ProveAsync(id switch { "f1" => Site.Member, "f2" => Site.Resident, _ => MdocClaim.AgeOver18 })))));
            Assert.Equal(ProofFailure.WrongClaim, result.Failure);
        }
    }

    [Fact]
    public async Task Facts_in_each_others_place_are_refused() => Assert.Equal(ProofFailure.WrongClaim,
        (await SendAsync(Both, async a => [("f1", await a.ProveAsync()), ("f0", await a.ProveAsync(Site.Member))])).Failure);

    [Fact]
    public async Task Two_facts_must_use_different_device_keys() => Assert.Equal(ProofFailure.ReusedDeviceKey,
        (await SendAsync(Both, async a => [("f0", await a.ProveAsync(device: TestKeys.Device)), ("f1", await a.ProveAsync(Site.Member, TestKeys.Device))])).Failure);

    [Fact]
    public async Task One_bad_fact_spoils_the_rest()
    {
        for (var bad = 0; bad < 2; bad++)
        {
            var result = await SendAsync(Both, async a =>
            [
                ("f0", await a.ProveAsync(transcript: bad == 0 ? ResponseBuilder.Transcript : null)),
                ("f1", await a.ProveAsync(Site.Member, transcript: bad == 1 ? ResponseBuilder.Transcript : null)),
            ]);
            Assert.Equal(ProofFailure.InvalidDeviceSignature, result.Failure);
            Assert.Empty(result.Facts);
        }
        _site.Trust = Site.Trusting(TestKeys.IssuerCertificate, MdocClaim.AgeOver18);
        Assert.Equal(ProofFailure.UntrustedIssuer, (await SendAsync(Both, async a => [("f0", await a.ProveAsync()), ("f1", await a.ProveAsync(Site.Member))])).Failure);
    }

    [Fact]
    public async Task Eight_facts_fit()
    {
        var claims = Enumerable.Range(0, 8).Select(i => new MdocClaim("example.club.facts.1", "example.club.facts.1", $"fact{i}_v1")).ToArray();
        _site.Trust = Site.Trusting(TestKeys.IssuerCertificate, claims);
        var result = await SendAsync(ProofPolicy.AllOf(claims), async a => await Task.WhenAll(claims.Select(async (c, i) => ($"f{i}", await a.ProveAsync(c)))));
        Assert.Equal(claims, result.Facts.Select(f => f.Claim));
    }
}
