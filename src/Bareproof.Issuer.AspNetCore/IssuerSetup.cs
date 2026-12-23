using Bareproof.Core.Keys;
using Bareproof.Core.Rules;

namespace Bareproof.Issuer.AspNetCore;

/// <summary>
/// An issuer whose keys come from .NET configuration: <c>Bareproof:Issuer:Key</c>, <c>Bareproof:Issuer:Certificate</c> and <c>Bareproof:Issuer:NonceKey</c>.
/// Each may hold several values, separated by spaces.
/// </summary>
public sealed class IssuerSetup
{
    internal IssuerSetup() { }

    internal bool IsDevelopment { get; private set; }

    /// <summary>What it can say about people. At least one.</summary>
    public IList<Fact> Facts { get; } = [];

    /// <summary>
    /// To sign with a key service instead of <c>Bareproof:Issuer:Key</c>. Its keys and certificates are not checked when the app starts, in case the service is
    /// briefly unreachable, so add the health check.
    /// </summary>
    public Func<IServiceProvider, IKeyRing>? Keys { get; set; }

    /// <summary>Uses throwaway keys and in-memory storage for whatever is not set. The app does not start with this unless its environment is Development.</summary>
    public void UseDevelopmentDefaults() => IsDevelopment = true;
}
