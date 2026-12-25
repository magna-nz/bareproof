using System.Net.Http.Headers;
using Bareproof.Core;
using Bareproof.Core.Mdoc;
using Bareproof.Testing.Tests.Support;

namespace Bareproof.Testing.Tests;

/// <summary>A reply over its limit is refused while it is read. Only a batch of credentials may be over 1 MiB.</summary>
public class ReplyLimitTests
{
    private const int MiB = 1024 * 1024;

    [Theory]
    [InlineData("/.well-known/openid-credential-issuer", 1)]
    [InlineData("/.well-known/oauth-authorization-server", 1)]
    [InlineData("/token", 1)]
    [InlineData("/nonce", 1)]
    [InlineData("/credential", 2)]
    public async Task A_reply_of_exactly_the_limit_is_read_and_one_byte_more_is_not(string step, int limit)
    {
        foreach (var extra in new[] { 0, 1 })
        {
            using var net = new Net();
            net.Change = (path, reply) =>
            {
                if (path != step) return reply;
                // Spaces after JSON change nothing.
                var body = reply.Content.ReadAsStringAsync().Result;
                reply.Content = Net.Content(body + new string(' ', limit * MiB + extra - body.Length));
                return reply;
            };
            if (extra == 0) Assert.Equal(3, await net.CollectAsync());
            else await AssertRefusedAsync(net, limit, () => net.CollectAsync());
        }
    }

    [Theory]
    [InlineData(23, 2)]
    [InlineData(24, 3)]
    [InlineData(100, 9)]
    public async Task The_limit_for_credentials_grows_with_the_batch(int count, int limit)
    {
        Assert.InRange((long)count * (64 * 1024 / 3 * 4 + 64), 1, limit * MiB); // The largest credentials allowed, as base64 in JSON.
        foreach (var extra in new[] { 0, 1 })
        {
            using var net = new Net(issuerOptions: new() { IssuerId = Net.IssuerId, Facts = [Net.Over18], MaxBatchSize = 100 });
            net.Change = (path, reply) =>
            {
                if (path != "/credential") return reply;
                var body = reply.Content.ReadAsStringAsync().Result;
                reply.Content = Net.Content(body.PadRight(limit * MiB + extra));
                return reply;
            };
            if (extra == 0) Assert.Equal(count, await net.CollectAsync(count));
            else await AssertRefusedAsync(net, limit, () => net.CollectAsync(count));
        }
    }

    [Theory]
    [InlineData("/.well-known/openid-credential-issuer", 1)]
    [InlineData("/.well-known/oauth-authorization-server", 1)]
    [InlineData("/token", 1)]
    [InlineData("/nonce", 1)]
    [InlineData("/credential", 2)]
    [InlineData("/request/", 1)]
    [InlineData("/response/", 1)]
    public async Task A_reply_with_no_length_is_not_read_far_past_the_limit(string step, int limit)
    {
        using var net = new Net();
        var isVisit = step is "/request/" or "/response/";
        if (isVisit) await net.CollectAsync();
        var stream = new Unsized(10 * MiB);
        net.Change = (path, reply) =>
        {
            if (!path.StartsWith(step, StringComparison.Ordinal)) return reply;
            reply.Content = new StreamContent(stream) { Headers = { ContentType = new MediaTypeHeaderValue("application/json") } };
            Assert.Null(reply.Content.Headers.ContentLength);
            return reply;
        };

        Func<Task> act = isVisit ? async () => await net.Wallet.PresentAsync(await net.AskAsync(), _ => true) : () => net.CollectAsync();
        var e = await Assert.ThrowsAsync<WalletRefusedException>(act);
        Assert.Contains($"sent more than {limit} MiB.", e.Message);
        Assert.InRange(stream.BytesRead, limit * MiB + 1, limit * MiB + 16 * 1024);
    }

    private static async Task AssertRefusedAsync(Net net, int limit, Func<Task> act)
    {
        var e = await Assert.ThrowsAsync<WalletRefusedException>(act);
        Assert.Contains($"sent more than {limit} MiB.", e.Message);
        Assert.Equal(0, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    /// <summary>Spaces, from a stream that cannot say how long it is.</summary>
    private sealed class Unsized(int size) : Stream
    {
        public int BytesRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = Math.Min(count, size - BytesRead);
            buffer.AsSpan(offset, read).Fill((byte)' ');
            BytesRead += read;
            return read;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
