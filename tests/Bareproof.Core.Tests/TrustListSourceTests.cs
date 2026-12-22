using System.Net;
using System.Text;
using Bareproof.Core.Tests.Support;
using Bareproof.Core.Trust;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class TrustListSourceTests
{
    private const int MaxSize = 4 * 1024 * 1024;
    private static readonly Uri Url = new("https://trust.example/list.jwt");
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    /// <summary>Plays the web server. No network is used.</summary>
    private sealed class FakeServer : HttpMessageHandler
    {
        private int _calls;
        public int Calls => _calls;
        public HttpRequestMessage? LastRequest { get; private set; }
        public Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> Answer { get; set; } = (_, _) => throw new HttpRequestException("Offline.");
        public void Give(string body, HttpStatusCode status = HttpStatusCode.OK) =>
            Answer = (request, _) => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body), RequestMessage = request });
        public void Fail() => Answer = (_, _) => throw new HttpRequestException("Offline.");

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref _calls);
            LastRequest = request;
            return Answer(request, ct);
        }
    }

    private readonly TestClock _clock = new(Now);
    private readonly FakeServer _server = new();
    private readonly TrustListSource _source;

    public TrustListSourceTests() => _source = Source();

    private TrustListSource Source(TimeSpan? refreshAfter = null) => new(new HttpClient(_server), Url, TestTrust.ListIssuer, TestTrust.Signer.PublicKey, refreshAfter, _clock);

    /// <summary>A list with one issuer, so that tests can see which list is in use.</summary>
    private static Task<string> List(long sequence, string issuer, DateTimeOffset? expiresAt = null, DateTimeOffset? issuedAt = null) => TestTrust.Create(sequence,
        new TrustSnapshot([new TrustedIssuer(new IssuerDescription($"https://{issuer}", 2, [IssuerCertificate]), new HashSet<MdocClaim> { MdocClaim.AgeOver18 })], []),
        issuedAt, expiresAt);

    private async Task<string> InUse(TrustListSource? source = null) => (await (source ?? _source).GetAsync()).Issuers[0].Issuer.IssuerId["https://".Length..];
    private async Task<TrustUnavailableException> AssertNothingTrusted() => await Assert.ThrowsAsync<TrustUnavailableException>(() => InUse());

    [Fact]
    public async Task Fetches_once_and_keeps_it_for_an_hour()
    {
        _server.Give(await List(1, "a"));
        for (var i = 0; i < 5; i++) Assert.Equal("a", await InUse());
        Assert.Equal((HttpMethod.Get, Url), (_server.LastRequest!.Method, _server.LastRequest.RequestUri));

        _server.Give(await List(2, "b"));
        _clock.Now += Hour - Second;
        Assert.Equal("a", await InUse());
        Assert.Equal(1, _server.Calls);
        _clock.Now += Second;
        Assert.Equal("b", await InUse()); // The first caller already gets the new one.
        Assert.Equal(2, _server.Calls);
    }

    [Fact]
    public async Task The_refresh_time_can_be_chosen()
    {
        var source = Source(TimeSpan.FromMinutes(10));
        _server.Give(await List(1, "a"));
        await InUse(source);
        _server.Give(await List(2, "b"));
        _clock.Now += TimeSpan.FromMinutes(10);
        Assert.Equal("b", await InUse(source));
    }

    [Fact]
    public async Task Parallel_callers_share_one_fetch()
    {
        var response = new TaskCompletionSource<HttpResponseMessage>();
        _server.Answer = (_, _) => response.Task;
        var callers = Enumerable.Range(0, 50).Select(_ => Task.Run(() => InUse())).ToArray();
        await Eventually.Is(() => ValueTask.FromResult(_server.Calls > 0));
        response.SetResult(new HttpResponseMessage { Content = new StringContent(await List(1, "a")), RequestMessage = _server.LastRequest });
        Assert.All(await Task.WhenAll(callers), id => Assert.Equal("a", id));
        Assert.Equal(1, _server.Calls);

        _clock.Now += Hour;
        await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(() => InUse())));
        Assert.Equal(2, _server.Calls);
    }

    [Fact]
    public async Task Cancelling_one_caller_leaves_the_fetch_running()
    {
        var response = new TaskCompletionSource<HttpResponseMessage>();
        _server.Answer = (_, _) => response.Task;
        using var cancel = new CancellationTokenSource();
        var impatient = _source.GetAsync(cancel.Token).AsTask();
        var patient = InUse();
        await Eventually.Is(() => ValueTask.FromResult(_server.Calls > 0));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => impatient.WaitAsync(TimeSpan.FromSeconds(10)));
        response.SetResult(new HttpResponseMessage { Content = new StringContent(await List(1, "a")), RequestMessage = _server.LastRequest });
        Assert.Equal("a", await patient);
    }

    [Fact]
    public async Task An_outage_keeps_the_old_list_until_it_ends_and_then_nothing_is_trusted()
    {
        var end = Now + 5 * Hour;
        _server.Give(await List(1, "a", end));
        await InUse();
        _server.Fail();
        for (_clock.Now = Now + Hour; _clock.Now < end; _clock.Now += 0.5 * Hour) Assert.Equal("a", await InUse());
        _clock.Now = end - Second;
        Assert.Equal("a", await InUse());
        _clock.Now = end;
        Assert.IsType<HttpRequestException>((await AssertNothingTrusted()).InnerException);

        _server.Give(await List(2, "b", end + Hour));
        _clock.Now += 3 * Second;
        Assert.Equal("b", await InUse());
    }

    [Fact]
    public async Task Nothing_is_trusted_before_the_first_list_arrives()
    {
        await AssertNothingTrusted();
        await AssertNothingTrusted();
        Assert.Equal(1, _server.Calls); // Not asked again at once.
        _server.Give(await List(1, "a"));
        _clock.Now += 3 * Second;
        Assert.Equal("a", await InUse());
    }

    [Fact]
    public async Task Removing_an_issuer_works_even_after_a_long_quiet_spell()
    {
        _server.Give(await List(1, "removed"));
        await InUse();
        _server.Give(await List(2, "b"));
        _clock.Now += 20 * Hour;
        Assert.Equal("b", await InUse());
    }

    [Fact]
    public async Task Nobody_gets_the_old_list_while_a_due_refresh_runs_even_if_the_last_one_was_slow()
    {
        var first = await List(1, "removed");
        _server.Answer = (request, _) =>
        {
            _clock.Now += TimeSpan.FromSeconds(8);
            return Task.FromResult(new HttpResponseMessage { Content = new StringContent(first), RequestMessage = request });
        };
        Assert.Equal("removed", await InUse());

        var second = await List(2, "b");
        var release = new TaskCompletionSource();
        _server.Answer = async (request, _) => { await release.Task; return new HttpResponseMessage { Content = new StringContent(second), RequestMessage = request }; };
        _clock.Now += Hour - TimeSpan.FromSeconds(4); // An hour since the last one began, but not since it ended.
        var caller = InUse();
        release.SetResult();
        Assert.Equal("b", await caller);
    }

    public static TheoryData<string> BadLists => ["older", "same sequence", "wrong signer", "wrong issuer", "expired", "damaged", "empty", "bad entry", "oversize"];

    private static async Task<string> BadList(string kind)
    {
        switch (kind)
        {
            case "older": return await List(4, "bad");
            case "same sequence": return await List(5, "bad");
            case "wrong signer": return await TrustList.CreateAsync(Issuer, TestTrust.ListIssuer, 6, TestTrust.Snapshot, Now, Now.AddDays(7));
            case "wrong issuer": return await TrustList.CreateAsync(TestTrust.Signer, "https://evil.example", 6, TestTrust.Snapshot, Now, Now.AddDays(7));
            case "expired": return await List(6, "bad", Now + Hour);
            case "damaged": return (await List(6, "bad"))[..^4] + "AAAA";
            case "empty": return "";
            case "oversize": return await List(6, "bad") + new string('A', MaxSize);
            default:
                var claims = TestTrust.Claims();
                claims["sequence"] = 6;
                claims["issuers"]![1]!["lifetime_weeks"] = 13;
                return await TestTrust.Sign(claims);
        }
    }

    [Theory]
    [MemberData(nameof(BadLists))]
    public async Task A_bad_list_never_replaces_a_good_one(string kind)
    {
        _server.Give(await List(5, "good"));
        await InUse();
        _server.Give(await BadList(kind));
        _clock.Now += Hour;
        Assert.Equal("good", await InUse());
        Assert.Equal(2, _server.Calls); // It was fetched, and refused.

        _server.Give(await List(6, "next")); // A bad list does not block the real one.
        _clock.Now += Hour;
        Assert.Equal("next", await InUse());
    }

    [Fact]
    public async Task The_sequence_is_remembered_after_the_list_ends()
    {
        _server.Give(await List(5, "a", Now + Hour));
        await InUse();
        _clock.Now += 2 * Hour;
        foreach (var bad in new[] { await List(4, "old"), await List(5, "swapped") })
        {
            _server.Give(bad);
            Assert.IsType<MalformedTrustListException>((await AssertNothingTrusted()).InnerException);
            _clock.Now += 3 * Second;
        }
        _server.Give(await List(6, "b"));
        Assert.Equal("b", await InUse());
    }

    [Fact]
    public async Task The_same_list_again_is_fine_even_if_signed_again()
    {
        var (first, again) = (await List(5, "a"), await List(5, "a"));
        Assert.NotEqual(first, again);
        foreach (var list in new[] { first, first, again })
        {
            _server.Give(list);
            Assert.Equal("a", await InUse());
            _clock.Now += Hour;
        }
        _server.Give(await BadList("same sequence"));
        Assert.Equal("a", await InUse());
        Assert.Equal(4, _server.Calls);
    }

    [Theory]
    [InlineData("https://evil.example/list.jwt")]
    [InlineData("https://trust.example/other.jwt")]
    [InlineData("https://trust.example/list.jwt?a")]
    [InlineData("http://trust.example/list.jwt")]
    public async Task Refuses_an_answer_from_another_address(string address)
    {
        var list = await List(1, "a");
        _server.Answer = (request, _) =>
        {
            request.RequestUri = new Uri(address); // What .NET's own handler does when it follows a redirect.
            return Task.FromResult(new HttpResponseMessage { Content = new StringContent(list), RequestMessage = request });
        };
        Assert.Contains("another address", (await AssertNothingTrusted()).InnerException!.Message);
    }

    [Fact]
    public async Task Refuses_an_answer_that_does_not_say_where_it_came_from()
    {
        var list = await List(1, "a");
        _server.Answer = (_, _) => Task.FromResult(new HttpResponseMessage { Content = new StringContent(list) { }, RequestMessage = new HttpRequestMessage() });
        await AssertNothingTrusted();
    }

    [Theory]
    [InlineData(HttpStatusCode.Found)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.Accepted)]
    [InlineData(HttpStatusCode.PartialContent)]
    public async Task Refuses_any_status_but_200(HttpStatusCode status)
    {
        _server.Give(await List(1, "a"), status);
        Assert.Contains($"{(int)status}", (await AssertNothingTrusted()).InnerException!.Message);
    }

    /// <summary>A body that hides its length, and counts what was read.</summary>
    private sealed class EndlessContent : HttpContent
    {
        public long Read;
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new InvalidOperationException("It was read into memory whole.");
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new Body(this));

        private sealed class Body(EndlessContent owner) : Stream
        {
            public override int Read(byte[] buffer, int offset, int count)
            {
                Array.Fill(buffer, (byte)'A', offset, count);
                owner.Read += count;
                return count;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    [Fact]
    public async Task Stops_reading_an_endless_answer()
    {
        var content = new EndlessContent();
        _server.Answer = (request, _) => Task.FromResult(new HttpResponseMessage { Content = content, RequestMessage = request });
        Assert.Contains("larger", (await AssertNothingTrusted()).InnerException!.Message);
        Assert.InRange(content.Read, MaxSize, MaxSize + 100_000);
    }

    [Fact]
    public async Task Refuses_a_large_answer_by_its_header_without_reading_it()
    {
        var content = new EndlessContent();
        content.Headers.ContentLength = MaxSize + 1;
        _server.Answer = (request, _) => Task.FromResult(new HttpResponseMessage { Content = content, RequestMessage = request });
        Assert.Contains("larger", (await AssertNothingTrusted()).InnerException!.Message);
        Assert.Equal(0, content.Read);
    }

    [Fact]
    public async Task Gives_up_after_10_seconds_and_keeps_the_old_list()
    {
        _server.Give(await List(1, "a"));
        await InUse();
        var cancelled = false;
        _server.Answer = async (_, ct) =>
        {
            try { await Task.Delay(Timeout.Infinite, ct); }
            finally { cancelled = true; }
            throw new InvalidOperationException();
        };
        _clock.Now += Hour;
        var waiting = InUse();
        await Eventually.Is(() => ValueTask.FromResult(_server.Calls == 2));
        _clock.Now += 10 * Second - TimeSpan.FromMilliseconds(1);
        await Task.Delay(20);
        Assert.False(waiting.IsCompleted);
        _clock.Now += TimeSpan.FromMilliseconds(1);
        Assert.Equal("a", await waiting.WaitAsync(10 * Second)); // Real seconds, so that a missing time limit fails instead of hanging.
        await Eventually.Is(() => ValueTask.FromResult(cancelled));
    }

    [Theory]
    [InlineData("http://trust.example/list.jwt")]
    [InlineData("ftp://trust.example/list.jwt")]
    [InlineData("https://user:pass@trust.example/list.jwt")]
    [InlineData("https://trust.example/list.jwt#part")]
    [InlineData("/list.jwt")]
    public void The_address_must_be_plain_https(string url) =>
        Assert.Throws<ArgumentException>(() => new TrustListSource(new HttpClient(_server), new Uri(url, UriKind.RelativeOrAbsolute), "x", TestTrust.Signer.PublicKey));

    [Fact]
    public void The_other_settings_must_make_sense()
    {
        var http = new HttpClient(_server);
        Assert.Throws<ArgumentNullException>(() => new TrustListSource(null!, Url, "x", TestTrust.Signer.PublicKey));
        Assert.Throws<ArgumentNullException>(() => new TrustListSource(http, null!, "x", TestTrust.Signer.PublicKey));
        Assert.Throws<ArgumentException>(() => new TrustListSource(http, Url, "", TestTrust.Signer.PublicKey));
        Assert.Throws<ArgumentException>(() => new TrustListSource(http, Url, "x", [1]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TrustListSource(http, Url, "x", TestTrust.Signer.PublicKey, TimeSpan.Zero));
    }

    [Fact]
    public async Task Works_with_the_real_clock()
    {
        _server.Give(await List(1, "a", DateTimeOffset.UtcNow.AddDays(1), DateTimeOffset.UtcNow));
        Assert.Equal("a", await InUse(new TrustListSource(new HttpClient(_server), Url, TestTrust.ListIssuer, TestTrust.Signer.PublicKey)));
    }
}
