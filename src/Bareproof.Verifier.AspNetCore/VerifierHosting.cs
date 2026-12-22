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
    /// <summary>Adds <see cref="BrowserProofs"/>, for your pages to use. Also register an <see cref="ITrustSource"/> and an <see cref="ITransactionStore"/>.</summary>
    /// <param name="keys">The site's request-signing keys. Not shared with an issuer in the same app, which has its own.</param>
    public static IServiceCollection AddBareproofVerifier(this IServiceCollection services, OpenIdVerifierOptions options, Func<IServiceProvider, IKeyRing> keys)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        services.AddSingleton(options);
        services.AddSingleton(provider => new OpenIdVerifier(options, keys(provider), provider.GetRequiredService<ITrustSource>(),
            provider.GetRequiredService<ITransactionStore>(), provider.GetService<TimeProvider>()));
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
        ReadyCheck.WarnAboutStorage(services.GetRequiredService<ITransactionStore>(), services.GetRequiredService<IHostEnvironment>(),
            services.GetRequiredService<ILoggerFactory>().CreateLogger<OpenIdVerifier>());

        var group = endpoints.MapGroup("");
        group.MapGet(Pattern(options.RequestUriBase), async (HttpContext c, string id) =>
            await HttpReplies.SendAsync(c.Response, await verifier.GetRequestObjectAsync(id, c.RequestAborted)));
        group.MapPost(Pattern(options.ResponseUriBase), (HttpContext c, string id) => HttpReplies.HandleAsync(c, OpenIdVerifier.MaxBodyBytes, (request, body, ct) =>
            verifier.ReceiveAnswerAsync(id, HttpReplies.ContentType(request), body, ct)));
        return group.AllowAnonymous().ExcludeFromDescription();
    }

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
