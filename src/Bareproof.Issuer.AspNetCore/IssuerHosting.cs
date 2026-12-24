using Bareproof.AspNetCore;
using Bareproof.Core;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Trust;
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
    private const string Section = "Bareproof:Issuer";

    /// <summary>
    /// Adds an <see cref="OpenIdIssuer"/> to inject where you create offers. Also register an <see cref="ISecretSource"/> and an
    /// <see cref="ITransactionStore"/>. Refused requests are logged without personal data.
    /// </summary>
    /// <typeparam name="TAttributes">Your user records. Created for each question, so it may use a database context.</typeparam>
    /// <param name="keys">The issuer's signing keys. Not shared with a site in the same app, which has its own.</param>
    /// <exception cref="InvalidOperationException">This app already has an issuer.</exception>
    public static IServiceCollection AddBareproofIssuer<TAttributes>(this IServiceCollection services, OpenIdIssuerOptions options, Func<IServiceProvider, IKeyRing> keys)
        where TAttributes : class, IAttributeSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        RequireFirst(services);
        return services.Add<TAttributes>(_ => options, keys, provider => provider.GetRequiredService<ISecretSource>(), provider => provider.GetRequiredService<ITransactionStore>());
    }

    /// <summary>
    /// The short way: keys come from the settings <c>Bareproof:Issuer:Key</c>, <c>Bareproof:Issuer:Certificate</c> and <c>Bareproof:Issuer:NonceKey</c>.
    /// Also register an <see cref="ITransactionStore"/>.
    /// </summary>
    /// <typeparam name="TAttributes">Your user records. Created for each question, so it may use a database context.</typeparam>
    /// <param name="address">The issuer's HTTPS address with no path, such as <c>https://id.example</c>.</param>
    /// <exception cref="InvalidOperationException">This app already has an issuer.</exception>
    public static IServiceCollection AddBareproofIssuer<TAttributes>(this IServiceCollection services, string address, Action<IssuerSetup> configure)
        where TAttributes : class, IAttributeSource
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(configure);
        RequireFirst(services);
        var setup = new IssuerSetup();
        configure(setup);
        if (setup.IsDevelopment) services.TryAddSingleton(provider => Read(provider).DevelopmentStore());
        services.AddSingleton(provider => new LocalIssuer(ct => provider.GetRequiredService<OpenIdIssuer>().GetDescriptionAsync(ct)));

        return services.Add<TAttributes>(
            provider =>
            {
                Read(provider).RequireAllowedEnvironment();
                return new OpenIdIssuerOptions { IssuerId = address, Facts = [.. setup.Facts], NonceSecretName = $"{Section}:NonceKey" };
            },
            provider => Read(provider).Keys(setup.Keys, host: null, clock => NewKey.ForIssuerAsync("Development", clock: clock),
                now => ValidityPeriod.For(now, new OpenIdIssuerOptions { IssuerId = address, Facts = [] }.LifetimeWeeks).ValidUntil),
            provider => Read(provider).NonceKeys("NonceKey"),
            provider => Read(provider).Store());

        Settings Read(IServiceProvider provider) => new(provider, Section, setup.IsDevelopment);
    }

    /// <summary>A second one would replace part of the first.</summary>
    private static void RequireFirst(IServiceCollection services)
    {
        if (services.Any(s => s.ServiceType == typeof(OpenIdIssuer))) throw new InvalidOperationException("An issuer is already added. Each app can have one.");
    }

    private static IServiceCollection Add<TAttributes>(this IServiceCollection services, Func<IServiceProvider, OpenIdIssuerOptions> options, Func<IServiceProvider, IKeyRing> keys,
        Func<IServiceProvider, ISecretSource> secrets, Func<IServiceProvider, ITransactionStore> store) where TAttributes : class, IAttributeSource
    {
        services.TryAddScoped<TAttributes>();
        services.AddSingleton(provider =>
        {
            var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdIssuer>();
            return new OpenIdIssuer(options(provider), keys(provider), secrets(provider),
                new ScopedAttributes<TAttributes>(provider.GetRequiredService<IServiceScopeFactory>()), store(provider),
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
        group.MapPost("/token", (HttpContext c) => HttpReplies.HandleAsync(c, OpenIdIssuer.MaxFormBytes, Token));
        group.MapPost("/credential", async (HttpContext c) =>
        {
            // Before the body is read, so that strangers cannot fill the memory with large ones.
            var refusal = await issuer.RefuseWithoutTokenAsync(HttpReplies.Header(c.Request, "Authorization"), HttpReplies.Header(c.Request, "DPoP"), c.RequestAborted);
            await (refusal is null ? HttpReplies.HandleAsync(c, OpenIdIssuer.MaxCredentialRequestBytes, Credential) : HttpReplies.SendAsync(c.Response, refusal));
        });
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
