using Bareproof.AspNetCore;
using Bareproof.Core;
using Bareproof.Core.Keys;
using Bareproof.Issuer.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Bareproof.Issuer.AspNetCore;

/// <summary>Runs an <see cref="OpenIdIssuer"/> in an ASP.NET Core app.</summary>
public static class IssuerHosting
{
    /// <summary>
    /// Adds an <see cref="OpenIdIssuer"/> to inject where you create offers. Also register an <see cref="ISecretSource"/> and an
    /// <see cref="ITransactionStore"/>. Refused requests are logged without personal data.
    /// </summary>
    /// <typeparam name="TAttributes">Your user records. Created for each question, so it may use a database context.</typeparam>
    /// <param name="keys">The issuer's signing keys. Not shared with a site in the same app, which has its own.</param>
    public static IServiceCollection AddBareproofIssuer<TAttributes>(this IServiceCollection services, OpenIdIssuerOptions options, Func<IServiceProvider, IKeyRing> keys)
        where TAttributes : class, IAttributeSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        services.TryAddScoped<TAttributes>();
        services.AddSingleton(provider =>
        {
            var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>();
            return new OpenIdIssuer(options, keys(provider), provider.GetRequiredService<ISecretSource>(),
                new ScopedAttributes<TAttributes>(provider.GetRequiredService<IServiceScopeFactory>()), provider.GetRequiredService<ITransactionStore>(),
                provider.GetService<TimeProvider>(),
                refusal => logger.Log(refusal.IsFault ? LogLevel.Warning : LogLevel.Information, "Refused a wallet's request with {Error}. {Detail}", refusal.Error, refusal.Detail));
        });
        return services;
    }

    /// <summary>
    /// Maps the issuer's five addresses. They must be public, at the root of the issuer ID, and served over HTTPS.
    /// Add a rate limit to what it returns.
    /// </summary>
    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public static IEndpointConventionBuilder MapBareproofIssuer(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var services = endpoints.ServiceProvider;
        var issuer = services.GetRequiredService<OpenIdIssuer>(); // Now, so that a bad option stops the app from starting.
        ReadyCheck.WarnAboutStorage(services.GetRequiredService<ITransactionStore>(), services.GetRequiredService<IHostEnvironment>(),
            services.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>());

        var group = endpoints.MapGroup("");
        group.MapGet("/.well-known/openid-credential-issuer", (HttpContext c) => HttpReplies.SendAsync(c.Response, issuer.GetIssuerMetadata()));
        group.MapGet("/.well-known/oauth-authorization-server", (HttpContext c) => HttpReplies.SendAsync(c.Response, issuer.GetServerMetadata()));
        group.MapPost("/nonce", async (HttpContext c) => await HttpReplies.SendAsync(c.Response, await issuer.CreateNonceAsync(c.RequestAborted)));
        group.MapPost("/token", (HttpContext c) => HttpReplies.HandleAsync(c, OpenIdIssuer.MaxBodyBytes, Token));
        group.MapPost("/credential", (HttpContext c) => HttpReplies.HandleAsync(c, OpenIdIssuer.MaxBodyBytes, Credential));
        return group.AllowAnonymous().ExcludeFromDescription();

        Task<ProtocolReply> Token(HttpRequest request, ReadOnlyMemory<byte> body, CancellationToken ct) =>
            issuer.TokenAsync(HttpReplies.ContentType(request), body, HttpReplies.Header(request, "DPoP"), ct);

        Task<ProtocolReply> Credential(HttpRequest request, ReadOnlyMemory<byte> body, CancellationToken ct) =>
            issuer.CredentialAsync(HttpReplies.ContentType(request), body, HttpReplies.Header(request, "Authorization"), HttpReplies.Header(request, "DPoP"), ct);
    }

    /// <summary>Healthy if credentials can be issued now.</summary>
    public static IHealthChecksBuilder AddBareproofIssuer(this IHealthChecksBuilder builder, string name = "bareproof-issuer") =>
        builder.Add(new HealthCheckRegistration(name, provider => new ReadyCheck(
            provider.GetRequiredService<OpenIdIssuer>().CheckReadyAsync, provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>()), null, null));

    private sealed class ScopedAttributes<T>(IServiceScopeFactory scopes) : IAttributeSource where T : class, IAttributeSource
    {
        public async Task<Core.Rules.UserAttributes?> GetAsync(string userId, CancellationToken ct = default)
        {
            await using var scope = scopes.CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<T>().GetAsync(userId, ct);
        }
    }
}
