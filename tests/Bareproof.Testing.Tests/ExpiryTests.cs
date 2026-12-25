using Bareproof.Core;
using Bareproof.Testing.Tests.Support;
using Bareproof.Verifier.OpenId;

namespace Bareproof.Testing.Tests;

/// <summary>Time that passes while a request is fetched, or while the user decides.</summary>
public class ExpiryTests
{
    private static readonly TimeSpan RequestLifetime = new OpenIdVerifierOptions
    {
        Host = "shop.example", ResponseUriBase = "https://shop.example/a", RequestUriBase = "https://shop.example/b", ReturnUri = "https://shop.example/c",
    }.RequestLifetime;

    private static async Task AssertRefusedAsync(Net net, string link, Func<ConsentRequest, bool> consent, string message)
    {
        var before = net.Wallet.CredentialsLeft(MdocClaim.AgeOver18);
        var time = net.Clock.Now;
        var e = await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.PresentAsync(link, consent));
        Assert.Contains(message, e.Message);
        Assert.Empty(net.SentTo("/response/"));
        net.Clock.Now = time; // So that credentials that have since expired are counted too.
        Assert.Equal(before, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_request_that_expires_while_the_user_decides_uses_up_nothing(bool encrypt)
    {
        using var net = new Net(encrypt);
        await net.CollectAsync();
        await AssertRefusedAsync(net, await net.AskAsync(), _ => { net.Clock.Now += RequestLifetime; return true; }, "The request expired");
    }

    [Fact]
    public async Task A_request_can_be_answered_until_the_moment_it_expires()
    {
        using var net = new Net();
        await net.CollectAsync();
        var next = await net.Wallet.PresentAsync(await net.AskAsync(), _ => { net.Clock.Now += RequestLifetime - TimeSpan.FromTicks(1); return true; });
        Assert.True((await net.CompleteAsync(next)).IsValid);
        Assert.Equal(2, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_user_is_not_asked_about_a_request_that_expired_while_it_was_fetched(bool encrypt)
    {
        using var net = new Net(encrypt);
        await net.CollectAsync();
        var link = await net.AskAsync();
        net.Change = (path, reply) =>
        {
            if (path.StartsWith("/request/", StringComparison.Ordinal)) net.Clock.Now += RequestLifetime;
            return reply;
        };
        await AssertRefusedAsync(net, link, _ => throw new InvalidOperationException("The user was asked."), "has expired");
    }

    [Fact]
    public async Task A_credential_that_expires_while_the_user_decides_is_not_sent()
    {
        using var net = new Net();
        await net.CollectAsync();
        net.Clock.Now = new(2027, 1, 10, 23, 59, 30, TimeSpan.Zero); // The credentials end at midnight.
        await AssertRefusedAsync(net, await net.AskAsync(), _ => { net.Clock.Now += TimeSpan.FromSeconds(30); return true; }, "A credential expired");
    }

    [Fact]
    public async Task A_credential_that_has_not_started_after_the_clock_goes_back_is_not_sent()
    {
        using var net = new Net();
        await net.CollectAsync();
        // Before the credentials start. The user agreed to them while the clock was ahead.
        await AssertRefusedAsync(net, await net.AskAsync(), _ => { net.Clock.Now -= TimeSpan.FromDays(7); return true; }, "A credential is not valid yet");
    }

    [Fact]
    public async Task Saying_no_to_an_expired_request_uses_up_nothing()
    {
        using var net = new Net();
        await net.CollectAsync();
        var link = await net.AskAsync();
        // The site no longer knows the request, so it refuses the no as well.
        await Assert.ThrowsAsync<WalletRefusedException>(() => net.Wallet.PresentAsync(link, _ => { net.Clock.Now += RequestLifetime; return false; }));
        Assert.Equal(3, net.Wallet.CredentialsLeft(MdocClaim.AgeOver18));
        Assert.DoesNotContain("vp_token", Assert.Single(net.SentTo("/response/")).Body);
    }
}
