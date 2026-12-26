using Bareproof.AspNetCore;
using Bareproof.Core;
using Bareproof.Core.Keys;
using Bareproof.Core.Trust;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Bareproof.Verifier.AspNetCore;

/// <summary>Runs an <see cref="OpenIdVerifier"/> in an ASP.NET Core app.</summary>
public static class VerifierHosting
{
    private const string Section = "Bareproof:Site";

    /// <summary>Adds <see cref="BrowserProofs"/>, for your pages to use. Also register an <see cref="ITrustSource"/> and an <see cref="ITransactionStore"/>.</summary>
    /// <param name="keys">The site's request-signing keys. Not shared with an issuer in the same app, which has its own.</param>
    /// <exception cref="InvalidOperationException">This app already has a site.</exception>
    public static IServiceCollection AddBareproofVerifier(this IServiceCollection services, OpenIdVerifierOptions options, Func<IServiceProvider, IKeyRing> keys)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        RequireFirst(services);
        return services.Add(options, keys, provider => provider.GetRequiredService<ITrustSource>(), provider => provider.GetRequiredService<ITransactionStore>());
    }

    /// <summary>
    /// The short way: keys come from the settings <c>Bareproof:Site:Key</c> and <c>Bareproof:Site:Certificate</c>, and wallets use addresses under
    /// <c>/bareproof</c>. Also register an <see cref="ITransactionStore"/>. Then use <see cref="MapBareproofCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult})"/>.
    /// </summary>
    /// <param name="address">The site's HTTPS address with no path, such as <c>https://shop.example</c>.</param>
    /// <exception cref="ArgumentException">The address is not allowed.</exception>
    /// <exception cref="InvalidOperationException">This app already has a site.</exception>
    public static IServiceCollection AddBareproofVerifier(this IServiceCollection services, string address, Action<SiteSetup> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(configure);
        if (!TrustList.IsIssuerId(address)) throw new ArgumentException("The address must be like https://shop.example, in lower case, with no path, final slash or final dot.", nameof(address));
        RequireFirst(services);
        var setup = new SiteSetup();
        configure(setup);
        if (setup.IsDevelopment) services.TryAddSingleton(provider => Read(provider).DevelopmentStore());
        if (setup.Trusted.Count > 0) services.AddSingleton<ITrustSource>(provider =>
        {
            Read(provider).RequireAllowedEnvironment();
            return new SettingsTrust(Read(provider), setup, provider.GetService<LocalIssuer>(), provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>());
        });
        services.AddSingleton<ProofCheck.Marker>();

        var host = new Uri(address).Host;
        var options = new OpenIdVerifierOptions
        {
            Host = host, RequestUriBase = $"{address}/bareproof/request", ResponseUriBase = $"{address}/bareproof/response", ReturnUri = address + ProofCheck.ReturnPath,
        };
        return services.Add(options,
            provider =>
            {
                Read(provider).RequireAllowedEnvironment();
                return Read(provider).Keys(setup.Keys, host, clock => NewKey.ForSiteAsync(host, clock: clock), now => now + options.RequestLifetime);
            },
            provider => provider.GetService<ITrustSource>() ?? throw new InvalidOperationException("No issuer is trusted. Call Trust in AddBareproofVerifier, or register an ITrustSource."),
            provider => Read(provider).Store());

        Settings Read(IServiceProvider provider) => new(provider, Section, setup.IsDevelopment);
    }

    /// <summary>A second one would replace part of the first.</summary>
    private static void RequireFirst(IServiceCollection services)
    {
        if (services.Any(s => s.ServiceType == typeof(OpenIdVerifier))) throw new InvalidOperationException("A site is already added. Each app can have one.");
    }

    private static IServiceCollection Add(this IServiceCollection services, OpenIdVerifierOptions options, Func<IServiceProvider, IKeyRing> keys,
        Func<IServiceProvider, ITrustSource> trust, Func<IServiceProvider, ITransactionStore> store)
    {
        services.AddSingleton(options);
        services.AddSingleton(provider => new OpenIdVerifier(options, keys(provider), trust(provider), store(provider), provider.GetService<TimeProvider>()));
        services.TryAddSingleton<BrowserProofs>();
        return services;
    }

    /// <summary>
    /// Maps the two addresses that wallets use, taken from <see cref="OpenIdVerifierOptions.RequestUriBase"/> and
    /// <see cref="OpenIdVerifierOptions.ResponseUriBase"/>. They must be public and served over HTTPS. Add a rate limit to what it returns, and to your page that starts a proof.
    /// </summary>
    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public static IEndpointConventionBuilder MapBareproofVerifier(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var services = endpoints.ServiceProvider;
        var verifier = services.GetRequiredService<OpenIdVerifier>(); // Now, so that a bad option stops the app from starting.
        var options = services.GetRequiredService<OpenIdVerifierOptions>();
        var environment = services.GetRequiredService<IHostEnvironment>();
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>();
        ReadyCheck.WarnAboutStorage(services.GetRequiredService<ITransactionStore>(), environment, logger);
        if (services.GetService<ITrustSource>() is TrustListSource { History: null } && !environment.IsDevelopment())
            logger.LogWarning("The signed trust list has no History. After a restart, this server could accept an older list that has not expired. Set TrustListSource.History, for example to your RedisTransactionStore.");

        var group = endpoints.MapGroup("");
        group.MapGet(Pattern(options.RequestUriBase), async (HttpContext c, string id) =>
            await HttpReplies.SendAsync(c.Response, await verifier.GetRequestObjectAsync(id, c.RequestAborted)));
        group.MapPost(Pattern(options.ResponseUriBase), (HttpContext c, string id) => HttpReplies.HandleAsync(c, OpenIdVerifier.MaxBodyBytes, (request, body, ct) =>
            verifier.ReceiveAnswerAsync(id, HttpReplies.ContentType(request), body, ct)));
        if (services.GetService<ProofCheck.Marker>() is not null) group.MapGet(ProofCheck.ReturnPath, ProofCheck.ReturnAsync);
        return group.AllowAnonymous().ExcludeFromDescription();
    }

    /// <summary>
    /// A whole check behind one button, for a wallet on the same device. Make the button a form that posts to <paramref name="path"/>. The visitor comes back,
    /// and <paramref name="finish"/> decides what happens next. Add a rate limit to what this returns. For a QR code, use <see cref="BrowserProofs"/>.
    /// If your page has a Content-Security-Policy with form-action, it must allow <c>'self' openid4vp:</c>.
    /// </summary>
    /// <param name="path">On this site, such as <c>/age-check</c>. <c>{path}/finish</c> is used too. It can have parts such as <c>{id}</c>, but not optional ones.</param>
    /// <exception cref="ArgumentException">The path has an optional part.</exception>
    /// <param name="finish">
    /// Called once with a valid result, and with an invalid one if the visitor refused, waited too long or came back without a proof. Keep what you decide
    /// in your own session, then usually redirect.
    /// </param>
    /// <exception cref="InvalidOperationException">The site was not added with <see cref="AddBareproofVerifier(IServiceCollection, string, Action{SiteSetup})"/>.</exception>
    public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, Func<HttpContext, ProofResult, IResult> finish) =>
        endpoints.MapBareproofCheck(path, ProofPolicy.Require(fact), finish);

    /// <inheritdoc cref="MapBareproofCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult})"/>
    public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, MdocClaim fact, Func<HttpContext, ProofResult, Task<IResult>> finish) =>
        endpoints.MapBareproofCheck(path, ProofPolicy.Require(fact), finish);

    /// <inheritdoc cref="MapBareproofCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult})"/>
    public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, IResult> finish)
    {
        ArgumentNullException.ThrowIfNull(finish);
        return ProofCheck.Map(endpoints, path, policy, (context, result) => Task.FromResult(finish(context, result)));
    }

    /// <inheritdoc cref="MapBareproofCheck(IEndpointRouteBuilder, string, MdocClaim, Func{HttpContext, ProofResult, IResult})"/>
    public static IEndpointConventionBuilder MapBareproofCheck(this IEndpointRouteBuilder endpoints, string path, ProofPolicy policy, Func<HttpContext, ProofResult, Task<IResult>> finish) =>
        ProofCheck.Map(endpoints, path, policy, finish);

    /// <summary>Healthy if proofs can be asked for and checked now.</summary>
    public static IHealthChecksBuilder AddBareproofVerifier(this IHealthChecksBuilder builder, string name = "bareproof-verifier") =>
        builder.Add(new HealthCheckRegistration(name, provider => new ReadyCheck(
            provider.GetRequiredService<OpenIdVerifier>().CheckReadyAsync, provider.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>()), null, null));

    private static string Pattern(string address)
    {
        var path = Uri.UnescapeDataString(new Uri(address).AbsolutePath).TrimEnd('/');
        return path.Replace("{", "{{").Replace("}", "}}") + "/{id}";
    }
}
