using Bareproof.Core;
using Bareproof.Core.Keys;

namespace Bareproof.Verifier.AspNetCore;

/// <summary>
/// A site whose keys come from .NET configuration: <c>Bareproof:Site:Key</c> and <c>Bareproof:Site:Certificate</c>.
/// Each may hold several values, separated by spaces.
/// </summary>
public sealed class SiteSetup
{
    internal SiteSetup() { }

    internal bool IsDevelopment { get; private set; }
    internal Dictionary<string, HashSet<MdocClaim>> Trusted { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// To sign with a key service instead of <c>Bareproof:Site:Key</c>. Its keys and certificates are not checked when the app starts, in case the service is
    /// briefly unreachable, so add the health check.
    /// </summary>
    public Func<IServiceProvider, IKeyRing>? Keys { get; set; }

    /// <summary>
    /// Trusts one issuer, for these facts only. Its public details come from the setting <c>Bareproof:Site:Issuers:{name}</c>: the text that the
    /// issuer gives you (<see cref="IssuerDescription.ToText"/>). Get that text in a way you trust, and again when the issuer changes its key.
    /// For many issuers, register an <see cref="Core.Trust.ITrustSource"/> instead.
    /// </summary>
    /// <param name="name">Your own name for the issuer.</param>
    public void Trust(string name, params MdocClaim[] facts)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(facts);
        if (facts.Length == 0) throw new ArgumentException("Name the facts that this issuer is trusted for.", nameof(facts));
        if (name.Contains(':')) throw new ArgumentException("A name cannot contain a colon.", nameof(name));
        if (!Trusted.TryAdd(name, [.. facts])) throw new ArgumentException($"{name} is already trusted. List all its facts together.", nameof(name));
    }

    /// <summary>
    /// Uses throwaway keys and in-memory storage for whatever is not set, and trusts an issuer in the same app.
    /// The app does not start with this unless its environment is Development.
    /// </summary>
    public void UseDevelopmentDefaults() => IsDevelopment = true;
}
