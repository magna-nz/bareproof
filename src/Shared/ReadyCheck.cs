using Bareproof.Core;
using Bareproof.Core.Keys;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Bareproof.AspNetCore;

internal sealed class ReadyCheck(Func<CancellationToken, Task> check, ILogger logger) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken ct = default)
    {
        try
        {
            await check(ct);
            return HealthCheckResult.Healthy();
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            // Other messages could hold secrets, such as a connection string.
            logger.LogWarning("{Name} is not ready. {Reason}", context.Registration.Name, e is SigningKeyException ? e.Message : e.GetType().Name + ".");
            // Only the type: health pages are often public.
            return new HealthCheckResult(context.Registration.FailureStatus, $"Not ready: {e.GetType().Name}.");
        }
    }

    /// <summary>In-memory storage works, but only for one server that never restarts.</summary>
    public static void WarnAboutStorage(ITransactionStore store, IHostEnvironment environment, ILogger logger)
    {
        if (store is InMemoryTransactionStore && !environment.IsDevelopment())
            logger.LogWarning("Bareproof is using in-memory storage. With more than one server, or after a restart, proofs fail and used codes can work again.");
    }
}
