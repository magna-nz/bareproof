// A bank that gives its customers' wallets proof that they are over 18. Copy it to start your own issuer.
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.RateLimiting;
using Bareproof.Core;
using Bareproof.Core.Rules;
using Bareproof.Issuer.AspNetCore;
using Bareproof.Issuer.OpenId;
using Bareproof.Redis;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using StackExchange.Redis;

Bank.Build(args).Run();

public static class Bank
{
    public static WebApplication Build(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var isDevelopment = builder.Environment.IsDevelopment();

        // In production, set Bareproof:Issuer:Key, Certificate and NonceKey. See "Keys and storage" in the docs.
        builder.Services.AddBareproofIssuer<UserRecords>(builder.Configuration["Address"]!, issuer =>
        {
            issuer.Facts.Add(Fact.AgeAtLeast(18));
            issuer.Facts.Add(BankFacts.LoyalCustomer);
            if (isDevelopment)
            {
                issuer.UseDevelopmentDefaults();
            }
        });
        if (!isDevelopment)
        {
            var redis = builder.Configuration.GetConnectionString("Redis") ?? throw new InvalidOperationException("ConnectionStrings:Redis is not set.");
            builder.Services.AddSingleton<ITransactionStore>(new RedisTransactionStore(ConnectionMultiplexer.Connect(redis)));
        }
        builder.Services.AddHealthChecks().AddBareproofIssuer();

        // Behind a proxy, set up forwarded headers too, or every visitor shares one limit.
        builder.Services.AddRateLimiter(limits =>
        {
            limits.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            // Marks which addresses have the two limits below.
            limits.AddPolicy("wallets", _ => RateLimitPartition.GetNoLimiter(""));
            // A customer can have thousands of IPv6 /64 networks inside one /48. The smaller limit is first, so that one visitor cannot use up the shared one.
            limits.GlobalLimiter = PartitionedRateLimiter.CreateChained(PerMinute(60, bits: 64), PerMinute(600, bits: 48));
        });

        // Use your own sign-in here.
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(cookie => cookie.LoginPath = "/");
        builder.Services.AddAuthorization();

        var app = builder.Build();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapHealthChecks("/health");
        app.MapBareproofIssuer().RequireRateLimiting("wallets");

        app.MapGet("/", () => Page("""
            <form method="post" action="/offer/age_over_18"><button>Add "over 18" to my wallet</button></form>
            <form method="post" action="/offer/loyal_customer_v1"><button>Add "loyal customer" to my wallet</button></form>
            """));

        // Only ever for the person who is signed in.
        app.MapPost("/offer/{fact}", async (string fact, ClaimsPrincipal user, OpenIdIssuer issuer, CancellationToken ct) =>
        {
            if (fact != "age_over_18" && fact != BankFacts.LoyalCustomer.Id)
            {
                return Results.NotFound();
            }
            var offer = await issuer.CreateOfferAsync(user.FindFirstValue(ClaimTypes.NameIdentifier)!, fact, ct: ct);
            return offer is null
                ? Page("<p>We can't confirm this for you.</p>")
                : Page($"""
                    <p><a href="{HtmlEncoder.Default.Encode(offer.Link)}">Open my wallet</a></p>
                    <p>When it asks for a code, type <strong>{offer.TransactionCode}</strong></p>
                    """);
        }).RequireAuthorization();

        // What verifiers need before they can trust you. It is public. They must be sure that it came from you.
        app.MapGet("/for-verifiers", async (OpenIdIssuer issuer, CancellationToken ct) =>
        {
            var description = await issuer.GetDescriptionAsync(ct);
            return description.ToText();
        });

        // A pretend sign-in with no password, so never outside development.
        if (isDevelopment)
        {
            app.MapGet("/sign-in/{user}", (string user) => Results.SignIn(
                new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, user)], "Pretend")), new() { RedirectUri = "/" }));
        }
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

    private static IResult Page(string body) => Results.Content($"<!doctype html><html lang=\"en\"><title>Example Bank</title><h1>Example Bank</h1>{body}</html>", "text/html; charset=utf-8");
}
