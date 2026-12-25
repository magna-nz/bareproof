using Bareproof.AspNetCore.Tests.Support;
using Bareproof.Testing;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace Bareproof.AspNetCore.Tests;

/// <summary>Proxies limit headers, so docs/production.html, SPEC.md and the specification state these sizes. Change them there too.</summary>
public class HeaderSizeTests
{
    private const int TokenBytes = 8129, CredentialBytes = 8205;

    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task The_DPoP_header_is_the_documented_size_and_Kestrel_accepts_it(string version)
    {
        await using var app = await LiveApp.StartAsync();
        var sizes = new Dictionary<string, int>();
        var wallet = new TestWallet(new Recorder(app.Handler(), Version.Parse(version), sizes), app.Trust);
        var offer = (await app.OfferAsync())!;
        Assert.Equal(1, await wallet.CollectAsync(offer.Link, offer.TransactionCode, 1));
        Assert.Equal(new() { ["/token"] = TokenBytes, ["/credential"] = CredentialBytes }, sizes);
    }

    [Fact]
    public void Kestrels_default_limits_leave_room_for_twice_the_header()
    {
        var limits = new KestrelServerLimits();
        Assert.True(limits.MaxRequestHeadersTotalSize >= 2 * CredentialBytes);
        Assert.True(limits.Http2.MaxRequestHeaderFieldSize >= 2 * CredentialBytes);
        Assert.True(limits.Http3.MaxRequestHeaderFieldSize >= 2 * CredentialBytes);
    }

    private sealed class Recorder(HttpMessageHandler inner, Version version, Dictionary<string, int> sizes) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            (request.Version, request.VersionPolicy) = (version, HttpVersionPolicy.RequestVersionExact);
            if (request.Headers.TryGetValues("DPoP", out var values)) sizes[request.RequestUri!.AbsolutePath] = values.Single().Length;
            var reply = await base.SendAsync(request, ct);
            Assert.Equal(version, reply.Version);
            return reply;
        }
    }
}
