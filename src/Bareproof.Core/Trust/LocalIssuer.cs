namespace Bareproof.Core.Trust;

/// <summary>An issuer in the same app, so that a site can trust its throwaway key during development.</summary>
internal sealed class LocalIssuer(Func<CancellationToken, Task<IssuerDescription>> describe)
{
    public Task<IssuerDescription> DescribeAsync(CancellationToken ct) => describe(ct);
}
