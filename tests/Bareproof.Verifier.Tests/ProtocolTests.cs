using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Jose;
using Bareproof.Core.Tests.Support;
using Bareproof.Verifier.OpenId;
using Bareproof.Verifier.Tests.Support;

namespace Bareproof.Verifier.Tests;

/// <summary>Who may answer, who may read the result, and how often.</summary>
public class ProtocolTests
{
    private readonly Site _site = new();

    private static void AssertRefused(ProtocolReply reply) =>
        Assert.Equal((400, "application/json", "{\"error\":\"invalid_request\"}"), (reply.Status, reply.ContentType, reply.Body));

    private void TurnOffEncryption() => _site.Options = _site.Options with { EncryptAnswers = false };

    [Fact]
    public async Task Good_bad_and_declined_answers_get_the_same_reply()
    {
        var shapes = new HashSet<string>();
        foreach (var flow in new[] { ProofFlow.SameDevice, ProofFlow.OtherDevice })
        {
            var replies = new List<ProtocolReply>();
            var good = await _site.AskAsync(flow: flow);
            replies.Add(await good.SendAsync(await good.ProveAsync()));
            var bad = await _site.AskAsync(flow: flow);
            replies.Add(await bad.SendAsync(await bad.ProveAsync(transcript: ResponseBuilder.Transcript)));
            var broken = await _site.AskAsync(flow: flow);
            replies.Add(await broken.SendAsync(JsonValue.Create("nonsense")));
            var no = await _site.AskAsync(flow: flow);
            replies.Add(await no.PostAsync(new() { ["error"] = "access_denied", ["state"] = no.Text("state") }));
            Assert.Single(replies.Select(r => (r.Status, r.ContentType, r.Body.Length, r.Body.Split("response_code")[0])).Distinct());
            shapes.Add(replies[0].Body.Split("response_code")[0]);
        }
        Assert.Equal(2, shapes.Count);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task A_wallet_can_decline(bool encryptionIsOn, bool sendEncrypted)
    {
        _site.Options = _site.Options with { EncryptAnswers = encryptionIsOn };
        var asked = await _site.AskAsync();
        var form = new Dictionary<string, string> { ["error"] = "access_denied", ["state"] = asked.Text("state") };
        if (sendEncrypted) form = new() { ["response"] = Encrypt(asked, """{"error":"access_denied","state":"STATE"}""") };
        var result = await _site.CompleteAsync(Asked.Code(await asked.PostAsync(form)));
        Assert.Equal(ProofFailure.Declined, result.Failure);
        AssertRefused(await asked.SendAsync(await asked.ProveAsync())); // Used up.
    }

    private static string Encrypt(Asked asked, string content) =>
        AnswerEncryption.Encrypt(asked.Key!.Value, Encoding.UTF8.GetBytes(content.Replace("STATE", asked.Text("state"))));

    [Fact]
    public async Task With_encryption_on_a_readable_token_is_refused_and_the_request_survives()
    {
        var asked = await _site.AskAsync();
        var token = Asked.Token(("proof", await asked.ProveAsync()));
        AssertRefused(await asked.PostAsync(new() { ["state"] = asked.Text("state"), ["vp_token"] = token.ToJsonString() }));
        Assert.True((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(token)))).IsValid);
    }

    [Theory]
    [InlineData("vp_token", "{}")]
    [InlineData("error", "access_denied")]
    public async Task An_encrypted_answer_comes_with_no_other_answer(string name, string value)
    {
        var asked = await _site.AskAsync();
        var form = asked.Form(Asked.Token(("proof", await asked.ProveAsync())));
        AssertRefused(await asked.PostAsync(new(form) { [name] = value }));
        Assert.True((await _site.CompleteAsync(Asked.Code(await asked.PostAsync(form)))).IsValid); // Alone, it is accepted.
    }

    [Fact]
    public async Task With_encryption_off_an_encrypted_answer_is_refused()
    {
        TurnOffEncryption();
        var asked = await _site.AskAsync();
        var key = AnswerEncryption.CreateKey();
        var response = AnswerEncryption.Encrypt(JsonElement.Parse(key.PublicJwk.ToJsonString()), Encoding.UTF8.GetBytes("{}"));
        AssertRefused(await asked.PostAsync(new() { ["response"] = response }));
        AssertRefused(await asked.PostAsync(new() { ["response"] = response, ["state"] = asked.Text("state"), ["vp_token"] = "{}" }));
    }

    public static TheoryData<string> MalformedContents =>
    [
        """{"vp_token":{}}""", """{"vp_token":{},"state":"wrong"}""", """{"vp_token":{},"state":1}""", """{"state":"STATE"}""", """{"vp_token":{},"error":"x","state":"STATE"}""",
        "[]", "", "{", """{"vp_token":{},"state":"STATE","state":"STATE"}""",
    ];

    [Theory, MemberData(nameof(MalformedContents))]
    public async Task Malformed_encrypted_content_is_a_400_and_the_request_survives(string content)
    {
        var asked = await _site.AskAsync();
        AssertRefused(await asked.PostAsync(new() { ["response"] = Encrypt(asked, content) }));
        Assert.True((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(await asked.ProveAsync())))).IsValid);
    }

    public static TheoryData<string> MalformedForms =>
    [
        "", "vp_token={}", "state=STATE", "state=wrong&vp_token={}", "state=&vp_token={}", "state=STATE&state=STATE&vp_token={}", "state=STATE&vp_token={}&error=x",
        "state=STATE&vp_token=%", "error=access_denied", "error=access_denied&state=wrong", "response=x",
    ];

    [Theory, MemberData(nameof(MalformedForms))]
    public async Task Malformed_forms_are_a_400_and_the_request_survives(string form)
    {
        TurnOffEncryption();
        var asked = await _site.AskAsync();
        AssertRefused(await asked.PostBytesAsync(Encoding.ASCII.GetBytes(form.Replace("STATE", asked.Text("state")))));
        Assert.True((await _site.CompleteAsync(Asked.Code(await asked.SendAsync(await asked.ProveAsync())))).IsValid);
    }

    [Fact]
    public async Task The_content_type_must_be_a_form()
    {
        var asked = await _site.AskAsync();
        var form = asked.Form(Asked.Token(("proof", await asked.ProveAsync())));
        foreach (var type in new[] { "application/json", "text/plain", "" }) AssertRefused(await asked.PostAsync(form, contentType: type));
        AssertRefused(await asked.PostBytesAsync([], contentType: null));
        Asked.Code(await asked.PostAsync(form, contentType: "application/x-www-form-urlencoded; charset=UTF-8"));
    }

    [Theory]
    [InlineData(false, 1, 128)]
    [InlineData(false, 2, 256)]
    [InlineData(true, 1, 256)]
    public async Task Answers_have_a_size_limit(bool encrypt, int facts, int kilobytes)
    {
        _site.Options = _site.Options with { EncryptAnswers = encrypt };
        var policy = facts == 1 ? Site.Over18 : ProofPolicy.AllOf(MdocClaim.AgeOver18, Site.Member);
        var asked = await _site.AskAsync(policy);
        var form = new Dictionary<string, string> { ["error"] = "x", ["state"] = asked.Text("state"), ["pad"] = "" };
        form["pad"] = new string('a', kilobytes * 1024 - Asked.Encode(form).Length + 1);
        AssertRefused(await asked.PostAsync(form));
        form["pad"] = form["pad"][1..];
        Asked.Code(await asked.PostAsync(form));
    }

    [Fact]
    public async Task An_answer_works_once()
    {
        var asked = await _site.AskAsync();
        var response = await asked.ProveAsync();
        var code = Asked.Code(await asked.SendAsync(response));
        AssertRefused(await asked.SendAsync(response));
        Assert.True((await _site.CompleteAsync(code)).IsValid);
    }

    [Fact]
    public async Task A_failed_answer_uses_up_the_request_too()
    {
        var asked = await _site.AskAsync();
        Asked.Code(await asked.SendAsync(await asked.ProveAsync(transcript: ResponseBuilder.Transcript)));
        AssertRefused(await asked.SendAsync(await asked.ProveAsync()));
    }

    [Theory]
    [InlineData(119, true)]
    [InlineData(120, false)]
    public async Task A_request_lasts_two_minutes(int seconds, bool works)
    {
        var asked = await _site.AskAsync();
        var response = await asked.ProveAsync();
        _site.Clock.Now += TimeSpan.FromSeconds(seconds);
        var reply = await asked.SendAsync(response);
        if (works) Assert.True((await _site.CompleteAsync(Asked.Code(reply))).IsValid);
        else AssertRefused(reply);
    }

    [Theory]
    [InlineData(119, true)]
    [InlineData(120, false)]
    public async Task A_result_lasts_two_minutes_even_after_a_late_answer(int seconds, bool works)
    {
        var asked = await _site.AskAsync();
        _site.Clock.Now += TimeSpan.FromSeconds(119);
        var code = Asked.Code(await asked.SendAsync(await asked.ProveAsync()));
        _site.Clock.Now += TimeSpan.FromSeconds(seconds);
        Assert.Equal(works, (await _site.CompleteAsync(code)).IsValid);
    }

    [Fact]
    public async Task Many_answers_at_once_on_two_servers_give_one_result()
    {
        for (var round = 0; round < 5; round++)
        {
            var asked = await _site.AskAsync();
            var other = _site.NewVerifier();
            var form = asked.Form(Asked.Token(("proof", await asked.ProveAsync())));
            var replies = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() => asked.PostAsync(form, i % 2 == 0 ? _site.Verifier : other))));
            var code = Asked.Code(Assert.Single(replies, r => r.Status == 200));
            var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() => (i % 2 == 0 ? _site.Verifier : other).CompleteAsync(Site.Session, Site.Over18, code))));
            Assert.Single(results, r => r.IsValid);
            Assert.Equal(19, results.Count(r => r.Failure == ProofFailure.NotAnswered));
        }
    }

    [Fact]
    public async Task A_wrong_session_policy_or_code_reads_nothing_and_uses_up_nothing()
    {
        var asked = await _site.AskAsync();
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync("early")).Failure);
        var code = Asked.Code(await asked.SendAsync(await asked.ProveAsync()));
        await _site.AskAsync(session: "another-session");
        foreach (var wrong in new[]
        {
            await _site.CompleteAsync(code, session: "another-session"), await _site.CompleteAsync(code, session: "no-session"),
            await _site.CompleteAsync(null), await _site.CompleteAsync(""), await _site.CompleteAsync(code + "A"), await _site.CompleteAsync(asked.Text("state")),
            await _site.CompleteAsync(code, ProofPolicy.Require(Site.Member)), await _site.CompleteAsync(code, ProofPolicy.AnyOf(Site.Over18, ProofPolicy.Require(Site.Member))),
        })
        {
            Assert.Equal((ProofFailure.NotAnswered, false, 0), (wrong.Failure, wrong.RelayProtected, wrong.Facts.Count));
        }
        Assert.True((await _site.CompleteAsync(code)).IsValid);
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code)).Failure);
    }

    [Fact]
    public async Task A_code_given_for_a_proof_from_another_device_is_refused()
    {
        var asked = await _site.AskAsync(flow: ProofFlow.OtherDevice);
        await asked.SendAsync(await asked.ProveAsync());
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync("code")).Failure);
        Assert.True((await _site.CompleteAsync(null)).IsValid);
    }

    [Fact]
    public async Task A_new_request_replaces_the_old_one()
    {
        var old = await _site.AskAsync();
        var response = await old.ProveAsync();
        var current = await _site.AskAsync();
        Assert.Equal(404, (await _site.Verifier.GetRequestObjectAsync(old.RequestId)).Status);
        AssertRefused(await old.SendAsync(response));
        Assert.True((await _site.CompleteAsync(Asked.Code(await current.SendAsync(await current.ProveAsync())))).IsValid);
    }

    [Fact]
    public async Task An_unread_result_is_gone_after_a_new_request()
    {
        var old = await _site.AskAsync();
        var code = Asked.Code(await old.SendAsync(await old.ProveAsync()));
        await _site.AskAsync();
        Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code)).Failure);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, true)] // The answer may be used up from here on, so the user would have to start again.
    [InlineData(3, true)]
    [InlineData(4, true)]
    public async Task A_wallet_that_hangs_up_does_not_lose_the_users_proof(int at, bool isFinished)
    {
        var asked = await _site.AskAsync(flow: ProofFlow.OtherDevice);
        var form = asked.Form(Asked.Token(("proof", await asked.ProveAsync())));
        using var caller = new CancellationTokenSource();
        _site.Store.Reset();
        _site.Store.Before = call =>
        {
            if (call == at) caller.Cancel();
            return Task.CompletedTask;
        };
        _site.Store.HonoursCancel = true;
        var body = await new FormUrlEncodedContent(form).ReadAsByteArrayAsync();
        var answer = _site.Verifier.ReceiveAnswerAsync(asked.AnswerId, "application/x-www-form-urlencoded", body, caller.Token);
        if (isFinished) Assert.Equal(200, (await answer).Status);
        else await Assert.ThrowsAnyAsync<OperationCanceledException>(() => answer);
        _site.Store.Reset();

        if (!isFinished) Assert.Equal(200, (await _site.Verifier.ReceiveAnswerAsync(asked.AnswerId, "application/x-www-form-urlencoded", body)).Status);
        Assert.True((await _site.CompleteAsync(null)).IsValid);
    }

    [Fact]
    public async Task A_browser_that_hangs_up_does_not_lose_the_result()
    {
        var asked = await _site.AskAsync();
        var code = Asked.Code(await asked.SendAsync(await asked.ProveAsync()));
        using var caller = new CancellationTokenSource();
        _site.Store.Reset();
        _site.Store.HonoursCancel = true;
        _site.Store.Before = call => call == 2 ? caller.CancelAsync() : Task.CompletedTask;
        Assert.True((await _site.Verifier.CompleteAsync(Site.Session, Site.Over18, code, caller.Token)).IsValid);
    }

    /// <summary>The new request comes before each store call of the old answer in turn.</summary>
    [Fact]
    public async Task An_answer_that_is_half_done_when_its_request_is_replaced_is_never_readable()
    {
        foreach (var flow in new[] { ProofFlow.SameDevice, ProofFlow.OtherDevice })
        {
            for (var at = 1; at <= 4; at++)
            {
                var old = await _site.AskAsync(flow: flow);
                var form = old.Form(Asked.Token(("proof", await old.ProveAsync())));
                _site.Store.Reset();
                _site.Store.Before = async call =>
                {
                    if (call != at) return;
                    _site.Store.Before = null;
                    await _site.Verifier.CreateRequestAsync(Site.Session, Site.Over18, flow);
                };
                var reply = await old.PostAsync(form);
                Assert.Null(_site.Store.Before);
                var code = flow == ProofFlow.SameDevice && reply.Status == 200 ? Asked.Code(reply) : null;
                Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(code)).Failure);
            }
        }
    }

    [Fact]
    public async Task Two_requests_started_together_leave_one_that_works()
    {
        for (var round = 0; round < 20; round++)
        {
            var requests = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => _site.NewVerifier().CreateRequestAsync(Site.Session, Site.Over18, ProofFlow.SameDevice))));
            Assert.Equal(4, requests.Distinct().Count());
        }
        var last = await _site.AskAsync();
        Assert.True((await _site.CompleteAsync(Asked.Code(await last.SendAsync(await last.ProveAsync())))).IsValid);
    }

    [Fact]
    public async Task A_proof_cannot_be_moved_to_another_request_session_or_site()
    {
        var first = await _site.AskAsync();
        var response = await first.ProveAsync();
        var second = await _site.AskAsync(session: "another-session");
        var moved = await _site.CompleteAsync(Asked.Code(await second.SendAsync(response)), session: "another-session");
        Assert.Equal(ProofFailure.InvalidDeviceSignature, moved.Failure);

        // A site that passes our request on to a wallet, but gives its own name, key or address.
        foreach (var (client, nonce, key, uri) in new (string?, string?, bool, string?)[]
        {
            ("x509_san_dns:evil.example", null, true, null), (null, "other", true, null), (null, null, false, null), (null, null, true, "https://shop.example/bareproof/response/other"),
        })
        {
            var asked = await _site.AskAsync();
            var transcript = Core.Mdoc.SessionTranscript.ForRedirect(client ?? asked.Text("client_id"), nonce ?? asked.Text("nonce"),
                key ? AnswerEncryption.Thumbprint(asked.Key!.Value) : null, uri ?? asked.Text("response_uri"));
            var result = await _site.CompleteAsync(Asked.Code(await asked.SendAsync(await asked.ProveAsync(transcript: transcript))));
            Assert.Equal(ProofFailure.InvalidDeviceSignature, result.Failure);
        }
    }

    [Fact]
    public async Task An_answer_for_another_requests_key_is_refused()
    {
        var (first, second) = (await _site.AskAsync(session: "a"), await _site.AskAsync(session: "b"));
        var form = first.Form(Asked.Token(("proof", await second.ProveAsync())), second.Text("state"));
        AssertRefused(await second.PostAsync(form));
    }

    [Fact]
    public async Task Two_sites_can_share_a_store()
    {
        var asked = await _site.AskAsync();
        var other = new OpenIdVerifier(_site.Options with { Host = "other.example", ResponseUriBase = "https://other.example/r" }, _site, _site, _site.Store, _site.Clock);
        Assert.Equal(404, (await other.GetRequestObjectAsync(asked.RequestId)).Status);
        var code = Asked.Code(await asked.SendAsync(await asked.ProveAsync()));
        Assert.Equal(ProofFailure.NotAnswered, (await other.CompleteAsync(Site.Session, Site.Over18, code)).Failure);
        Assert.True((await _site.CompleteAsync(code)).IsValid);
    }

    [Fact]
    public async Task Store_failures_never_give_a_valid_result()
    {
        foreach (var failure in new Exception[] { new StoreFullException(), new TimeoutException(), new OperationCanceledException() })
        {
            for (var at = 1; at <= 4; at++)
            {
                await Assert.ThrowsAsync(failure.GetType(), async () =>
                {
                    Fail(at, failure);
                    await _site.Verifier.CreateRequestAsync(Site.Session, Site.Over18, ProofFlow.OtherDevice);
                });
                _site.Store.Reset();

                var asked = await _site.AskAsync(flow: ProofFlow.OtherDevice);
                var form = asked.Form(Asked.Token(("proof", await asked.ProveAsync())));
                Fail(at, failure);
                Assert.Equal((503, "{\"error\":\"temporarily_unavailable\"}"), await StatusAsync(asked.PostAsync(form)));
                _site.Store.Reset();
                Assert.Equal(ProofFailure.NotAnswered, (await _site.CompleteAsync(null)).Failure);
            }
            var last = await _site.AskAsync(flow: ProofFlow.OtherDevice);
            Fail(1, failure);
            Assert.Equal(503, (await _site.Verifier.GetRequestObjectAsync(last.RequestId)).Status);
            _site.Store.Reset();
            await last.SendAsync(await last.ProveAsync());
            for (var at = 1; at <= 2; at++)
            {
                Fail(at, failure);
                await Assert.ThrowsAsync(failure.GetType(), () => _site.CompleteAsync(null));
                _site.Store.Reset();
            }
            Assert.True((await _site.CompleteAsync(null)).IsValid);
        }

        void Fail(int at, Exception failure)
        {
            _site.Store.Reset();
            _site.Store.Before = call => call == at ? throw failure : Task.CompletedTask;
        }
        static async Task<(int, string)> StatusAsync(Task<ProtocolReply> reply) => ((await reply).Status, (await reply).Body);
    }

    [Fact]
    public async Task Secrets_are_stored_only_as_hashes_and_identifiers_not_at_all()
    {
        var asked = await _site.AskAsync();
        var response = await asked.ProveAsync(device: TestKeys.Device);
        var before = _site.Store.Written.Count;
        var code = Asked.Code(await asked.SendAsync(response));
        await _site.CompleteAsync(code);

        // The signed request holds the state, because wallets must be able to fetch it. Nothing else may.
        var jwt = _site.Store.Written.Single(w => w.Length > 5000 && Encoding.ASCII.GetString(w).StartsWith("eyJ"));
        var rest = _site.Store.Written.Where(w => w != jwt).ToArray();
        foreach (var secret in new[] { Site.Session, asked.RequestId, asked.Text("state"), code })
            Assert.DoesNotContain(rest, w => w.AsSpan().IndexOf(Encoding.ASCII.GetBytes(secret)) >= 0);

        var after = _site.Store.Written.Skip(before).ToArray();
        foreach (var trace in new[] { TestKeys.Device.PublicKey, TestKeys.IssuerCertificate, response, Jwk.Thumbprint(TestKeys.Device.PublicKey) })
        {
            Assert.DoesNotContain(after, w => w.AsSpan().IndexOf(trace) >= 0);
            Assert.DoesNotContain(after, w => Encoding.Latin1.GetString(w).Contains(Base64Url.Encode(trace.AsSpan(0, 30))));
        }
        Assert.DoesNotContain(after, w => Encoding.Latin1.GetString(w).Contains("2026"));
    }
}
