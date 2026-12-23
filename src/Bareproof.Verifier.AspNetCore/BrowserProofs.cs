using System.Security.Cryptography;
using Bareproof.Core.Jose;
using Bareproof.Verifier.OpenId;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Bareproof.Verifier.AspNetCore;

/// <summary>Asks for proofs from your pages. Ties each one to the browser with a cookie that holds only a random number.</summary>
public sealed class BrowserProofs(OpenIdVerifier verifier, ILogger<BrowserProofs> logger)
{
    /// <summary>The prefix makes browsers refuse this cookie from other hosts, subdomains included.</summary>
    public const string CookieName = "__Host-bareproof";
    private const int SecretSize = 32;
    private const int CookieLength = 43;

    private static readonly CookieOptions Cookie = new() { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/", IsEssential = true };

    /// <summary>
    /// Starts a proof, replacing this browser's earlier one. Show the link as a button on a phone, or as a QR code elsewhere.
    /// Call it from a POST, and not after the response has started. Add a rate limit to that page: each start uses storage for 4 minutes by default,
    /// and anyone can open it.
    /// </summary>
    public Task<ProofRequest> StartAsync(HttpContext context, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (ReadSession(context) is not { } session)
        {
            session = Base64Url.Encode(RandomNumberGenerator.GetBytes(SecretSize));
            context.Response.Cookies.Append(CookieName, session, Cookie);
        }
        return verifier.CreateRequestAsync(session, policy, flow, ct);
    }

    /// <summary>
    /// The result, once. While it is <see cref="ProofFailure.NotAnswered"/>, a page showing a QR code may ask again every few seconds.
    /// Keep what you decide in your own session.
    /// </summary>
    /// <param name="policy">What this page needs. It must equal the one the proof was started with.</param>
    /// <param name="responseCode">For a same-device proof, the <c>response_code</c> after the # of the return address. Null for a QR code.</param>
    public async Task<ProofResult> FinishAsync(HttpContext context, ProofPolicy policy, string? responseCode, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(policy);
        if (ReadSession(context) is not { } session) return new ProofResult(ProofFailure.NotAnswered, [], RelayProtected: false);
        var result = await verifier.CompleteAsync(session, policy, responseCode, ct);
        if (result.Failure is not (ProofFailure.None or ProofFailure.NotAnswered)) logger.LogInformation("A proof failed with {Failure}.", result.Failure);
        return result;
    }

    private static string? ReadSession(HttpContext context) => ReadCookie(context, CookieName) is { Length: CookieLength } value ? value : null;

    /// <summary>
    /// ASP.NET Core ignores case in cookie names, but a browser may protect only the exact <c>__Host-</c>. A subdomain could then set <c>__host-</c>.
    /// Only plain spaces are skipped, because other white space could hide the prefix from the browser in the same way.
    /// </summary>
    internal static string? ReadCookie(HttpContext context, string name)
    {
        var start = name + "=";
        var cookie = context.Request.Headers.Cookie.SelectMany(header => (header ?? "").Split(';')).Select(c => c.TrimStart(' ')).LastOrDefault(c => c.StartsWith(start, StringComparison.Ordinal));
        return cookie is null ? null : Uri.UnescapeDataString(cookie[start.Length..]);
    }
}
