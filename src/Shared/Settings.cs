using System.Security.Cryptography;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Keys;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Bareproof.AspNetCore;

/// <summary>Reads keys from .NET configuration, and stops the app from starting if they are missing or wrong. Compiled into both hosting packages.</summary>
/// <param name="section">Such as <c>Bareproof:Site</c>.</param>
internal sealed class Settings(IServiceProvider services, string section, bool isDevelopment)
{
    private const int MinNonceKeySize = 32;
    private static readonly char[] Separators = [' ', ',', '\r', '\n', '\t'];

    private readonly IConfiguration _configuration = services.GetRequiredService<IConfiguration>();
    private readonly TimeProvider _clock = services.GetService<TimeProvider>() ?? TimeProvider.System;

    public string? this[string name] => _configuration[$"{section}:{name}"] is { } text && !string.IsNullOrWhiteSpace(text) ? text : null;

    /// <summary>Throwaway keys in production would change at every restart, and differ between servers.</summary>
    public void RequireAllowedEnvironment()
    {
        if (isDevelopment && !services.GetRequiredService<IHostEnvironment>().IsDevelopment())
            throw new InvalidOperationException("UseDevelopmentDefaults works only when the environment is Development.");
    }

    public ITransactionStore Store() => services.GetService<ITransactionStore>()
        ?? throw new InvalidOperationException("Register an ITransactionStore: RedisTransactionStore for more than one server, or InMemoryTransactionStore for only one.");

    /// <param name="host">What the certificate must be for. Null for an issuer.</param>
    public IKeyRing Keys(string? host, Func<TimeProvider, Task<NewKey>> create)
    {
        if (this["Key"] is null && this["Certificate"] is null && isDevelopment)
        {
            var key = create(_clock).GetAwaiter().GetResult();
            services.GetRequiredService<ILoggerFactory>().CreateLogger("Bareproof").LogWarning("{Setting} is not set, so this run uses a throwaway key.", $"{section}:Key");
            return new StaticKeyRing(new CertifiedKey(new SoftwareSigningKey(Convert.FromBase64String(key.Key)), Convert.FromBase64String(key.Certificate)));
        }

        foreach (var name in new[] { "Key", "Certificate" })
            if (this[name] is null) throw new InvalidOperationException($"{section}:{name} is not set. NewKey makes a key and its certificate. For development, you can call UseDevelopmentDefaults instead.");

        var ring = new SecretKeyRing(new TextSecretSource(name => _configuration[name]), $"{section}:Key", Certificates);
        try
        {
            ring.GetAsync().AsTask().GetAwaiter().GetResult().Current(_clock.GetUtcNow());
            foreach (var certificate in Certificates().Select(Core.Crypto.Certificates.Read))
            {
                if (host is null && certificate.Host is not null) throw new InvalidOperationException("A site's certificate cannot be used by an issuer.");
                if (certificate.Host != host) throw new InvalidOperationException($"A certificate is for {certificate.Host ?? "an issuer"}, not {host}.");
            }
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or SecretUnavailableException)
        {
            throw new InvalidOperationException($"{section}:Key and {section}:Certificate cannot be used. {e.Message}", e);
        }
        return ring;
    }

    public ISecretSource NonceKeys(string name)
    {
        if (this[name] is null && isDevelopment)
            return new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { [$"{section}:{name}"] = [RandomNumberGenerator.GetBytes(MinNonceKeySize)] });
        if (this[name] is null) throw new InvalidOperationException($"{section}:{name} is not set. It is 32 random bytes in base64, the same on every server.");

        var source = new TextSecretSource(setting => _configuration[setting]);
        try
        {
            if (source.GetAsync($"{section}:{name}").AsTask().GetAwaiter().GetResult().Any(key => key.Length < MinNonceKeySize))
                throw new InvalidOperationException($"{section}:{name} is too short. It must be at least 32 random bytes in base64.");
        }
        catch (SecretUnavailableException e)
        {
            throw new InvalidOperationException($"{section}:{name} cannot be used. {e.Message}", e);
        }
        return source;
    }

    /// <summary>Asked on every use, so that a new certificate needs no restart if the configuration reloads.</summary>
    private byte[][] Certificates() => [.. (this["Certificate"] ?? "").Split(Separators, StringSplitOptions.RemoveEmptyEntries).Select(text =>
    {
        var der = new byte[text.Length];
        return Convert.TryFromBase64String(text, der, out var size) ? der[..size] : throw new FormatException("A certificate is not base64.");
    })];
}
