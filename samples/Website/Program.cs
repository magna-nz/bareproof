// A shop with a page that only adults may see. Copy it to start checking proofs on your own site.
using System.Net;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Bareproof.Core;
using Bareproof.Redis;
using Bareproof.Verifier.AspNetCore;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using StackExchange.Redis;

WineShop.Build(args).Run();

public static class WineShop
{
    // The bank's own fact. The bank tells you its document type and name, which ends with the version.
    private static readonly MdocClaim LoyalCustomer = new("example.bank.facts.1", "example.bank.facts.1", "loyal_customer_v1");

    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var isDevelopment = builder.Environment.IsDevelopment();

        // Always set Bareproof:Site:Issuers:ExampleBank. In production, also set Bareproof:Site:Key and Certificate. See "Keys and storage" in the docs.
        builder.Services.AddBareproofVerifier(builder.Configuration["Address"]!, verifier =>
        {
            verifier.Trust("ExampleBank", MdocClaim.AgeOver18, LoyalCustomer);
            if (isDevelopment)
            {
                verifier.UseDevelopmentDefaults();
            }
        });
        if (!isDevelopment)
        {
            var redis = builder.Configuration.GetConnectionString("Redis") ?? throw new InvalidOperationException("ConnectionStrings:Redis is not set.");
            builder.Services.AddSingleton<ITransactionStore>(new RedisTransactionStore(ConnectionMultiplexer.Connect(redis)));
        }
        builder.Services.AddHealthChecks().AddBareproofVerifier();

        // Behind a proxy, set up forwarded headers too, or every visitor shares one limit.
        builder.Services.AddRateLimiter(limits =>
        {
            limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            // Marks which addresses have the two limits below.
            limits.AddPolicy("visitors", _ => RateLimitPartition.GetNoLimiter(""));
            // A customer can have thousands of IPv6 /64 networks inside one /48. The smaller limit is first, so that one visitor cannot use up the shared one.
            limits.GlobalLimiter = PartitionedRateLimiter.CreateChained(PerMinute(60, bits: 64), PerMinute(600, bits: 48));
        });

        // This site's own cookie, which remembers the answer for a day. With more than one server, share the data protection keys too.
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(cookie =>
        {
            cookie.LoginPath = "/";
            cookie.ExpireTimeSpan = TimeSpan.FromDays(1);
            cookie.SlidingExpiration = false;
        });
        builder.Services.AddAuthorization(rules => rules.AddPolicy("adults", rule => rule.RequireClaim("over_18")));

        var app = builder.Build();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapHealthChecks("/health");
        app.MapBareproofVerifier().RequireRateLimiting("visitors");

        app.MapGet("/", () => Page("""
            <p>You must be over 18 to see our wine.</p>
            <form method="post" action="/age-check"><button>Prove I'm over 18</button></form>
            <form method="post" action="/discount"><button>Get the loyal customer discount</button></form>
            """));

        app.MapBareproofCheck("/age-check", MdocClaim.AgeOver18, (http, result) =>
        {
            if (!result.IsValid)
            {
                return Results.Redirect("/sorry");
            }
            var visitor = new ClaimsPrincipal(new ClaimsIdentity([new Claim("over_18", "yes")], "Bareproof"));
            return Results.SignIn(visitor, new() { RedirectUri = "/wine" });
        }).RequireRateLimiting("visitors");

        app.MapBareproofCheck("/discount", LoyalCustomer, (http, result) =>
        {
            if (!result.IsValid)
            {
                return Results.Redirect("/sorry");
            }
            return Page("<p>Your discount code is EXAMPLE10.</p>");
        }).RequireRateLimiting("visitors");

        app.MapGet("/wine", () => Page("<p>Welcome to the wine section.</p>")).RequireAuthorization("adults");
        app.MapGet("/sorry", () => Page("<p>We couldn't check that. <a href=\"/\">Try again</a></p>"));
        return app;
    }

    /// <summary>The network a visitor is in. One home or phone has at least a whole IPv6 /64, so its addresses must share a limit.</summary>
    private static string Network(HttpContext http, int bits)
    {
        var address = http.Connection.RemoteIpAddress ?? IPAddress.None;
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        // All of an IPv4 address, or the start of an IPv6 one.
        return Convert.ToHexString(address.GetAddressBytes().Take(bits / 8).ToArray());
    }

    private static PartitionedRateLimiter<HttpContext> PerMinute(int calls, int bits) => PartitionedRateLimiter.Create<HttpContext, string>(http =>
        http.GetEndpoint()?.Metadata.GetMetadata<EnableRateLimitingAttribute>() is null
            ? RateLimitPartition.GetNoLimiter("")
            : RateLimitPartition.GetFixedWindowLimiter(Network(http, bits), _ => new FixedWindowRateLimiterOptions { PermitLimit = calls, Window = TimeSpan.FromMinutes(1) }));

    private static IResult Page(string body) => Results.Content($"<!doctype html><html lang=\"en\"><title>Example Shop</title><h1>Example Shop</h1>{body}</html>", "text/html; charset=utf-8");
}
