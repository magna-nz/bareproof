using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Trust;

namespace Bareproof.Testing;

/// <summary>
/// A pretend wallet for testing issuers and sites. It follows every wallet rule, except that the caller decides when it refills. Keeps keys in memory. Not for real use.
/// It throws <see cref="WalletRefusedException"/> when a server breaks a rule. May be used by several threads.
/// </summary>
public sealed class TestWallet
{
    private const int MaxBatch = 100;
    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _collecting = []; // By issuer.
    private readonly WalletHttp _http;
    private readonly ITrustSource _trust;
    private readonly TimeProvider _clock;
    private readonly Lock _lock = new();
    private readonly List<WalletCredential> _credentials = [];
    private readonly Dictionary<MdocClaim, RefillGrant> _refills = [];

    /// <param name="http">Must not follow redirects.</param>
    /// <exception cref="ArgumentException">It follows redirects.</exception>
    public TestWallet(HttpMessageHandler http, ITrustSource trust, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(trust);
        (_http, _trust, _clock) = (new WalletHttp(http), trust, clock ?? TimeProvider.System);
    }

    /// <summary>Unused and still valid.</summary>
    public int CredentialsLeft(MdocClaim claim)
    {
        lock (_lock) return Usable(claim).Count();
    }

    /// <summary>Accepts an offer. Returns how many credentials it got, which may be fewer than <paramref name="count"/>.</summary>
    public async Task<int> CollectAsync(string offerLink, string? transactionCode, int count = 10, CancellationToken ct = default)
    {
        RequireCount(count);
        var text = SiteRequest.ReadLink(offerLink, "openid-credential-offer")["credential_offer"] ?? throw Json.Refuse("The link has no credential_offer.");
        JsonElement offer;
        try
        {
            offer = StrictJson.ParseObject(Encoding.UTF8.GetBytes(text), 64 * 1024);
        }
        catch (MalformedJoseException e)
        {
            throw Json.Refuse($"The offer is not allowed. {e.Message}");
        }

        const string where = "The offer";
        var issuerId = offer.RequiredText("credential_issuer", where);
        var ids = offer.Required("credential_configuration_ids", JsonValueKind.Array, where).Texts("credential_configuration_ids");
        Json.Require(ids.Length == 1, "An offer must be for one credential.");
        var details = offer.Required("grants", JsonValueKind.Object, where).Required(IssuerSession.CodeGrant, JsonValueKind.Object, where);
        Json.Require(details.Has("tx_code") == transactionCode is not null, transactionCode is null ? "This offer needs its transaction code." : "This offer has no transaction code.");

        var grant = new Dictionary<string, string> { ["grant_type"] = IssuerSession.CodeGrant, ["pre-authorized_code"] = details.RequiredText("pre-authorized_code", where) };
        if (transactionCode is not null) grant["tx_code"] = transactionCode;
        // A new key for each offer, so that two offers cannot be linked by it.
        return await CollectAsync(issuerId, ids[0], grant, new SoftwareSigningKey(MlDsa.GenerateSeed()), count, ct).ConfigureAwait(false);
    }

    /// <summary>Gets another batch without a new offer.</summary>
    /// <exception cref="WalletRefusedException">There is no refresh token for this fact, or the issuer refused it.</exception>
    public async Task<int> RefillAsync(MdocClaim claim, int count = 10, CancellationToken ct = default)
    {
        RequireCount(count);
        RefillGrant? refill;
        lock (_lock) _refills.TryGetValue(claim, out refill);
        if (refill is null) throw Json.Refuse("The issuer gave no refresh token for this fact.");
        var grant = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = refill.RefreshToken };
        return await CollectAsync(refill.IssuerId, refill.ConfigurationId, grant, refill.DpopKey, count, ct).ConfigureAwait(false);
    }

    private async Task<int> CollectAsync(string issuerId, string configurationId, Dictionary<string, string> grant, ISigningKey dpopKey, int count, CancellationToken ct)
    {
        // One at a time from each issuer. Otherwise a slow one that began before a key change could delete the credentials of a newer one.
        var turn = _collecting.GetOrAdd(issuerId, _ => new SemaphoreSlim(1, 1));
        await turn.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // Checked before anything is sent.
            var entries = (await _trust.GetAsync(ct).ConfigureAwait(false)).Issuers.Where(i => i.Issuer.IssuerId == issuerId).ToArray();
            Json.Require(entries.Length > 0, "The issuer is not on the trust list.");
            Json.Require(entries.Length == 1, "The issuer is on the trust list twice.");
            var trusted = entries[0];
            var session = new IssuerSession(_http, trusted, configurationId, dpopKey, _clock);
            var (credentials, refill) = await session.CollectAsync(grant, count, ct).ConfigureAwait(false);
            lock (_lock)
            {
                // Sites refuse these: they have expired, or the issuer's key, lifetime or allowed facts changed. They would be used before the new ones.
                // Worked out first, so that an error in between cannot leave the list half changed.
                var now = _clock.GetUtcNow();
                var refused = _credentials.Where(c => c.IssuerId == issuerId && (now >= c.Validity.ValidUntil
                    || !trusted.AllowedClaims.Contains(c.Claim) || !trusted.Issuer.CouldHaveIssued(c.CertificateDer, c.Validity))).ToHashSet();
                _credentials.RemoveAll(refused.Contains);
                _credentials.AddRange(credentials);
                if (refill is not null) _refills[credentials[0].Claim] = refill;
            }
            return credentials.Count;
        }
        finally
        {
            turn.Release();
        }
    }

    /// <summary>Uses the first group it can satisfy. Returns the page to open next, if any.</summary>
    /// <param name="consent">Called once every check has passed. Return false to decline, which uses up nothing.</param>
    /// <exception cref="WalletRefusedException">A check failed, or the request or a credential expired before the user agreed.</exception>
    public async Task<string?> PresentAsync(string requestLink, Func<ConsentRequest, bool> consent, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(consent);
        var request = await SiteRequest.FetchAsync(_http, requestLink, _clock, ct).ConfigureAwait(false);

        AskedFact[] asked;
        WalletCredential[] chosen;
        lock (_lock)
        {
            (asked, chosen) = request.Groups.Select(group => (group, Choose(group))).FirstOrDefault(c => c.Item2 is not null) is ({ } group, { } found)
                ? (group, found) : throw Json.Refuse("There are not enough unused credentials for this request.");
        }

        if (!consent(new ConsentRequest(request.Host, [.. chosen.Select(c => new ConsentFact(c.Claim, c.IssuerId))])))
            return await PostAsync(request, new() { ["error"] = "access_denied", ["state"] = request.State }, ct).ConfigureAwait(false);

        // Forgotten before anything is sent. If sending fails they stay forgotten, because the site may have seen them.
        lock (_lock)
        {
            if (!chosen.All(_credentials.Contains)) throw Json.Refuse("Another request used these credentials first. Try again.");
            // The user may have taken a while. Nothing is used up yet, so stop if the answer would come too late.
            var now = _clock.GetUtcNow();
            Json.Require(now < request.ExpiresAt, "The request expired before the user agreed. Start again.");
            Json.Require(chosen.All(c => c.Validity.ValidFrom <= now), "A credential is not valid yet. The clock may have changed. Start again.");
            Json.Require(chosen.All(c => now < c.Validity.ValidUntil), "A credential expired before the user agreed. Start again.");
            _credentials.RemoveAll(chosen.Contains);
        }

        var transcript = request.SessionTranscript();
        var token = new JsonObject();
        foreach (var (fact, credential) in asked.Zip(chosen))
        {
            var response = await DeviceResponse.CreateAsync(credential.IssuerSigned, credential.Key, transcript, ct).ConfigureAwait(false);
            token[fact.Id] = new JsonArray(Base64Url.Encode(response));
        }
        if (request.EncryptionKey is not { } key)
            return await PostAsync(request, new() { ["vp_token"] = token.ToJsonString(), ["state"] = request.State }, ct).ConfigureAwait(false);

        var content = new JsonObject { ["vp_token"] = token, ["state"] = request.State };
        return await PostAsync(request, new() { ["response"] = AnswerEncryption.Encrypt(key, Encoding.UTF8.GetBytes(content.ToJsonString())) }, ct).ConfigureAwait(false);
    }

    private async Task<string?> PostAsync(SiteRequest request, Dictionary<string, string> form, CancellationToken ct)
    {
        var reply = await _http.PostAsync(request.ResponseUri, new FormUrlEncodedContent(form), NoHeaders, ct).ConfigureAwait(false);
        var next = StrictJson.Text(reply, "redirect_uri");
        return Uri.TryCreate(next, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? next : null;
    }

    /// <summary>A different credential for every fact, or null if there are not enough. Call inside the lock.</summary>
    private WalletCredential[]? Choose(AskedFact[] group)
    {
        var chosen = new List<WalletCredential>();
        foreach (var fact in group)
        {
            if (Usable(fact.Claim).FirstOrDefault(c => !chosen.Contains(c)) is not { } credential) return null;
            chosen.Add(credential);
        }
        return [.. chosen];
    }

    private IEnumerable<WalletCredential> Usable(MdocClaim claim)
    {
        var now = _clock.GetUtcNow();
        return _credentials.Where(c => c.Claim == claim && c.Validity.ValidFrom <= now && now < c.Validity.ValidUntil);
    }

    private static void RequireCount(int count)
    {
        if (count is < 1 or > MaxBatch) throw new ArgumentOutOfRangeException(nameof(count), $"Collect 1 to {MaxBatch} at a time.");
    }
}
