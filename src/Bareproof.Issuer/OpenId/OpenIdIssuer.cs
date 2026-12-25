using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Rules;
using Bareproof.Core.Trust;

namespace Bareproof.Issuer.OpenId;

/// <summary>
/// Gives wallets batches of one-time credentials over OpenID4VCI 1.0. Safe to share between requests.
/// Pass each request's body and headers to the matching method and send the reply as it is, with <c>Cache-Control: no-store</c>.
/// </summary>
public sealed class OpenIdIssuer
{
    internal const int MaxFormBytes = 16 * 1024;
    internal const int MaxCredentialRequestBytes = 1024 * 1024;
    private const int MaxUserIdLength = 256;
    private const int SecretSize = 32;
    private const int TransactionCodeLength = 8;
    private const int TransactionCodeCount = 100_000_000;

    private readonly OpenIdIssuerOptions _options;
    private readonly Dictionary<string, Fact> _facts;
    private readonly IssuerMetadata _metadata;
    private readonly IKeyRing _keys;
    private readonly IAttributeSource _attributes;
    private readonly TimeProvider _clock;
    private readonly Action<IssuerRefusal>? _onRefused;
    private readonly TrialSigner _trial;
    private readonly Grants _grants;
    private readonly NonceMaker _nonces;

    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public OpenIdIssuer(OpenIdIssuerOptions options, IKeyRing keys, ISecretSource secrets, IAttributeSource attributes, ITransactionStore store,
        TimeProvider? clock = null, Action<IssuerRefusal>? onRefused = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(attributes);
        ArgumentNullException.ThrowIfNull(store);
        _options = Validate(options);
        _facts = _options.Facts.ToDictionary(f => f.Id, StringComparer.Ordinal);
        _metadata = new IssuerMetadata(_options);
        (_keys, _attributes, _clock, _onRefused) = (keys, attributes, clock ?? TimeProvider.System, onRefused);
        _grants = new Grants(_options.IssuerId, store, _clock);
        _trial = new TrialSigner(_clock);
        _nonces = new NonceMaker(_options.IssuerId, _options.NonceSecretName, secrets, _clock);
    }

    /// <summary>For health checks. Throws if keys, secrets or storage would stop credentials being issued now. Does not notice a store that is full.</summary>
    /// <remarks>Makes a trial signature at most once a minute, so it can be that late to notice that a key has stopped signing.</remarks>
    public async Task CheckReadyAsync(CancellationToken ct = default)
    {
        var keys = await _keys.GetAsync(ct).ConfigureAwait(false);
        CertifiedKey signer;
        try
        {
            signer = FindSigner(keys, ValidityPeriod.For(_clock.GetUtcNow(), _options.LifetimeWeeks));
        }
        catch (InvalidOperationException e)
        {
            throw new SigningKeyException(e.Message, e); // So that the reason can be logged.
        }
        await _trial.CheckAsync(signer.Key, ct).ConfigureAwait(false);
        await _nonces.CreateAsync(ct).ConfigureAwait(false);
        await _grants.CheckReadyAsync(ct).ConfigureAwait(false);
    }

    /// <summary>What sites and wallets need in order to trust this issuer.</summary>
    public async Task<IssuerDescription> GetDescriptionAsync(CancellationToken ct = default)
    {
        var keys = await _keys.GetAsync(ct).ConfigureAwait(false);
        return new IssuerDescription(_options.IssuerId, _options.LifetimeWeeks, [.. keys.Keys.Select(k => k.CertificateDer), .. keys.RetiredCertificates]);
    }

    /// <summary>Call only for the signed-in user. Null if the fact is not true of them, or not known.</summary>
    /// <param name="userId">Your own ID for the user, 1 to 256 characters. It is kept in the store until the user's last token ends.</param>
    /// <param name="requireTransactionCode">Turn off only if nobody but the user can see the link. Otherwise whoever opens it first gets the credentials.</param>
    /// <exception cref="ArgumentException">There is no such fact, or the user ID is not allowed.</exception>
    public async Task<CredentialOffer?> CreateOfferAsync(string userId, string factId, bool requireTransactionCode = true, CancellationToken ct = default)
    {
        RequireUserId(userId);
        ArgumentNullException.ThrowIfNull(factId);
        if (!_facts.TryGetValue(factId, out var fact)) throw new ArgumentException("There is no such fact.", nameof(factId));
        if (await FindValidityAsync(userId, fact, ct).ConfigureAwait(false) is null) return null;

        var code = NewSecret();
        var transactionCode = requireTransactionCode
            ? RandomNumberGenerator.GetInt32(TransactionCodeCount).ToString($"D{TransactionCodeLength}", CultureInfo.InvariantCulture) : null;
        var codeHash = transactionCode is null ? null : _grants.HashTransactionCode(code, transactionCode);
        await _grants.AddOfferAsync(code, new Grant(userId, factId, codeHash), ct).ConfigureAwait(false);

        var grant = new JsonObject { ["pre-authorized_code"] = code };
        if (transactionCode is not null) grant["tx_code"] = new JsonObject { ["length"] = TransactionCodeLength, ["input_mode"] = "numeric" };
        var offer = new JsonObject
        {
            ["credential_issuer"] = _options.IssuerId,
            ["credential_configuration_ids"] = new JsonArray(factId),
            ["grants"] = new JsonObject { [IssuerMetadata.CodeGrant] = grant },
        };
        return new CredentialOffer($"openid-credential-offer://?credential_offer={Uri.EscapeDataString(offer.ToJsonString())}", transactionCode);
    }

    /// <summary>
    /// Stops all refills and unfinished offers for a user. Credentials they hold still work until they expire.
    /// Change your user records first, so that <see cref="IAttributeSource"/> no longer allows them a new offer.
    /// </summary>
    public Task StopUserAsync(string userId, CancellationToken ct = default)
    {
        RequireUserId(userId);
        return _grants.StopUserAsync(userId, ct);
    }

    /// <summary>For <c>GET /.well-known/openid-credential-issuer</c>.</summary>
    public ProtocolReply GetIssuerMetadata() => _metadata.Issuer;

    /// <summary>For <c>GET /.well-known/oauth-authorization-server</c>.</summary>
    public ProtocolReply GetServerMetadata() => _metadata.Server;

    /// <summary>For <c>POST /nonce</c>.</summary>
    public Task<ProtocolReply> CreateNonceAsync(CancellationToken ct = default) =>
        ReplyAsync(async () => new JsonObject { ["c_nonce"] = await _nonces.CreateAsync(ct).ConfigureAwait(false) }, ct);

    /// <summary>For <c>POST /token</c>. Do not read more than 16 KiB of the body, or wait long for it.</summary>
    /// <param name="contentType">The header as sent. Join repeated ones with a comma.</param>
    /// <param name="dpopHeaders">Every DPoP header that was sent.</param>
    public Task<ProtocolReply> TokenAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> dpopHeaders, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(dpopHeaders);
        return ReplyAsync(() => CreateTokenAsync(contentType, body, dpopHeaders, ct), ct);
    }

    /// <summary>
    /// For <c>POST /credential</c>. Do not read more than 1 MiB of the body, or wait long for it: anyone can start a request and never finish it.
    /// </summary>
    /// <param name="contentType">The header as sent. Join repeated ones with a comma.</param>
    /// <param name="authorizationHeaders">Every Authorization header that was sent.</param>
    /// <param name="dpopHeaders">Every DPoP header that was sent.</param>
    public Task<ProtocolReply> CredentialAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> authorizationHeaders,
        IReadOnlyList<string> dpopHeaders, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(authorizationHeaders);
        ArgumentNullException.ThrowIfNull(dpopHeaders);
        return ReplyAsync(() => CreateCredentialsAsync(contentType, body, authorizationHeaders, dpopHeaders, ct), ct);
    }

    /// <summary>The reply to a sender who has no working token, or null. For a host to call before it reads a large body. Uses nothing up.</summary>
    internal async Task<ProtocolReply?> RefuseWithoutTokenAsync(IReadOnlyList<string> authorizationHeaders, IReadOnlyList<string> dpopHeaders, CancellationToken ct = default)
    {
        var reply = await ReplyAsync(async () =>
        {
            await FindTokenGrantAsync(authorizationHeaders, dpopHeaders, ct).ConfigureAwait(false);
            return [];
        }, ct).ConfigureAwait(false);
        return reply.Status == 200 ? null : reply;
    }

    private async Task<JsonObject> CreateTokenAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> dpopHeaders, CancellationToken ct)
    {
        if (!HttpText.IsType(contentType, HttpText.Form)) throw RefusedException.InvalidRequest("The body must be a form.");
        Dictionary<string, string> form;
        try
        {
            form = HttpText.ParseForm(body.Span, MaxFormBytes);
        }
        catch (MalformedFormException e)
        {
            throw RefusedException.InvalidRequest(e.Message);
        }

        var isRefill = form.GetValueOrDefault("grant_type") switch
        {
            null => throw RefusedException.InvalidRequest("There is no grant_type."),
            IssuerMetadata.CodeGrant => false,
            IssuerMetadata.RefreshGrant when _options.AllowRefills => true,
            _ => throw new RefusedException("unsupported_grant_type", "The grant type is not supported."),
        };
        var secretField = isRefill ? "refresh_token" : "pre-authorized_code";
        if (!form.TryGetValue(secretField, out var secret)) throw RefusedException.InvalidRequest($"There is no {secretField}.");
        var requestedFact = form.TryGetValue("authorization_details", out var details) ? CredentialRequest.ReadAuthorizationDetails(details) : null;

        // Nothing is stored for a sender who has no real code or token, so strangers cannot fill the store.
        var dpop = Dpop.Check(dpopHeaders, _metadata.TokenEndpoint, null, 400, _clock.GetUtcNow());
        var grant = isRefill ? await _grants.FindRefreshTokenAsync(secret, ct).ConfigureAwait(false) : await _grants.FindOfferAsync(secret, ct).ConfigureAwait(false);
        if (grant is null || !_facts.TryGetValue(grant.FactId, out var fact)) throw RefusedException.InvalidGrant($"The {secretField} is unknown, used or expired.");
        if (isRefill && grant.KeyId != dpop.KeyId) throw RefusedException.InvalidGrant("The refresh token belongs to another key.");
        if (requestedFact is not null && requestedFact != fact.Id) throw RefusedException.InvalidRequest("authorization_details asks for another credential.");
        // Before the proof is marked, so that someone who has the link but not the code cannot fill the store either.
        if (!isRefill) await CheckTransactionCodeAsync(secret, grant, form.GetValueOrDefault("tx_code"), ct).ConfigureAwait(false);
        await UseProofAsync(dpop, secret, 400, ct).ConfigureAwait(false);

        if (await FindValidityAsync(grant.UserId, fact, ct).ConfigureAwait(false) is null)
        {
            if (isRefill) await _grants.DeleteRefreshTokenAsync(secret, ct).ConfigureAwait(false);
            throw RefusedException.InvalidGrant("The fact is no longer true.");
        }

        // Saved before the grant is used up, so that StopUserAsync cannot miss it. See Grants.
        var (accessToken, refreshToken) = (NewSecret(), !isRefill && _options.AllowRefills ? NewSecret() : null);
        var tokenGrant = new Grant(grant.UserId, fact.Id, KeyId: dpop.KeyId);
        await _grants.AddTokenAsync(accessToken, tokenGrant, ct).ConfigureAwait(false);
        if (refreshToken is not null) await _grants.AddRefreshTokenAsync(refreshToken, tokenGrant, _options.RefillLifetime, ct).ConfigureAwait(false);

        var stillAllowed = isRefill
            ? await _grants.FindRefreshTokenAsync(secret, ct).ConfigureAwait(false) is not null
            : await _grants.UseOfferAsync(secret, ct).ConfigureAwait(false);
        if (!stillAllowed)
        {
            // Tidying up only. Nobody was given these tokens.
            await _grants.UseTokenAsync(accessToken, ct).ConfigureAwait(false);
            if (refreshToken is not null) await _grants.DeleteRefreshTokenAsync(refreshToken, ct).ConfigureAwait(false);
            throw RefusedException.InvalidGrant($"The {secretField} was used or stopped by another request.");
        }

        var reply = new JsonObject { ["access_token"] = accessToken, ["token_type"] = "DPoP", ["expires_in"] = (int)Grants.TokenLifetime.TotalSeconds };
        if (refreshToken is not null) reply["refresh_token"] = refreshToken;
        if (requestedFact is not null) reply["authorization_details"] = CredentialRequest.WriteAuthorizationDetails(fact.Id);
        return reply;
    }

    private async Task UseProofAsync(CheckedDpop dpop, string secret, int failureStatus, CancellationToken ct)
    {
        var request = await _grants.TakeRequestAsync(secret, dpop, ct).ConfigureAwait(false)
            ?? throw new RefusedException("temporarily_unavailable", "There were too many requests with one code or token.", 429);
        if (await _grants.MarkUsedAsync(dpop, ct).ConfigureAwait(false)) return;

        // Not counted. Otherwise someone who captured one request could send it again and again to lock its owner out.
        await _grants.GiveBackAsync(request).ConfigureAwait(false);
        throw new RefusedException("invalid_dpop_proof", "The DPoP proof was used before.", failureStatus);
    }

    private async Task CheckTransactionCodeAsync(string code, Grant offer, string? transactionCode, CancellationToken ct)
    {
        if (offer.CodeHash is null != transactionCode is null) throw RefusedException.InvalidRequest("tx_code is missing, or was not asked for.");
        if (transactionCode is null) return;

        // The attempt is counted before the code is compared, so that guesses sent at the same moment count too.
        var attempt = await _grants.TakeAttemptAsync(code, ct).ConfigureAwait(false) ?? throw RefusedException.InvalidGrant("There were too many wrong tx_codes.");
        var isRight = CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(_grants.HashTransactionCode(code, transactionCode)), Encoding.ASCII.GetBytes(offer.CodeHash!));
        if (!isRight) throw RefusedException.InvalidGrant("The tx_code is wrong.");
        await _grants.GiveBackAsync(attempt).ConfigureAwait(false);
    }

    private async Task<JsonObject> CreateCredentialsAsync(string? contentType, ReadOnlyMemory<byte> body, IReadOnlyList<string> authorizationHeaders,
        IReadOnlyList<string> dpopHeaders, CancellationToken ct)
    {
        var (token, dpop, grant, fact) = await FindTokenGrantAsync(authorizationHeaders, dpopHeaders, ct).ConfigureAwait(false);
        await UseProofAsync(dpop, token, 401, ct).ConfigureAwait(false);

        if (!HttpText.IsType(contentType, HttpText.Json)) throw RefusedException.InvalidCredentialRequest("The body must be JSON.");
        var request = CredentialRequest.Read(body.Span, MaxCredentialRequestBytes, fact.Id);
        var keyProofs = KeyProofs.Check(request.Proofs, _options.MaxBatchSize, _options.IssuerId, dpop.PublicKey, _clock.GetUtcNow());
        var nonce = await _nonces.CheckAsync(keyProofs.Nonce, ct).ConfigureAwait(false) ?? throw RefusedException.InvalidNonce("The nonce is forged or expired.");

        var validity = await FindValidityAsync(grant.UserId, fact, ct).ConfigureAwait(false)
            ?? throw new RefusedException("credential_request_denied", "The fact is no longer true.");
        var signer = await GetSignerAsync(validity, ct).ConfigureAwait(false);

        var batch = await _grants.TakeBatchAsync(grant.UserId, fact.Id, _options.MaxBatchesPerDay, ct).ConfigureAwait(false)
            ?? throw new RefusedException("temporarily_unavailable", "The user has had today's batches of this fact.", 429);
        var isIssued = false;
        try
        {
            if (!await _grants.MarkUsedAsync(nonce, ct).ConfigureAwait(false)) throw RefusedException.InvalidNonce("The nonce was used before.");
            var credentials = await Task.WhenAll(keyProofs.PublicKeys.Select(key => IssuerSigned.CreateAsync(signer, fact.Claim, key, validity, ct))).ConfigureAwait(false);

            // Last, so that a failure above leaves the token usable, and a user stopped meanwhile gets nothing.
            isIssued = await _grants.UseTokenAsync(token, ct).ConfigureAwait(false);
            if (!isIssued) throw RefusedException.InvalidToken("The token was used or stopped by another request.");
            return new JsonObject
            {
                ["credentials"] = new JsonArray([.. credentials.Select(c => new JsonObject { ["credential"] = Base64Url.Encode(c) })]),
            };
        }
        finally
        {
            if (!isIssued) await GiveBackQuietlyAsync(batch).ConfigureAwait(false);
        }
    }

    private async Task<(string Token, CheckedDpop Dpop, Grant Grant, Fact Fact)> FindTokenGrantAsync(
        IReadOnlyList<string> authorizationHeaders, IReadOnlyList<string> dpopHeaders, CancellationToken ct)
    {
        const string scheme = "DPoP ";
        if (authorizationHeaders is not [var authorization] || !authorization.StartsWith(scheme, StringComparison.OrdinalIgnoreCase))
            throw RefusedException.InvalidToken("There must be one Authorization header, with a DPoP token.");
        var token = authorization[scheme.Length..].Trim(' ');

        var dpop = Dpop.Check(dpopHeaders, _metadata.CredentialEndpoint, token, 401, _clock.GetUtcNow());
        var grant = await _grants.FindTokenAsync(token, ct).ConfigureAwait(false);
        if (grant is null || !_facts.TryGetValue(grant.FactId, out var fact)) throw RefusedException.InvalidToken("The token is unknown, used or expired.");
        if (grant.KeyId != dpop.KeyId) throw RefusedException.InvalidToken("The token belongs to another key.");
        return (token, dpop, grant, fact);
    }

    /// <summary>The dates to issue with, if the fact is true for all of the time the credential could be used. Otherwise null.</summary>
    private async Task<ValidityPeriod?> FindValidityAsync(string userId, Fact fact, CancellationToken ct)
    {
        var attributes = await _attributes.GetAsync(userId, ct).ConfigureAwait(false);
        var now = _clock.GetUtcNow();
        var validity = ValidityPeriod.For(now, _options.LifetimeWeeks);
        return attributes is not null && fact.Rule.Evaluate(attributes, now, validity.ValidUntil) == Truth.True ? validity : null;
    }

    private async Task<CertifiedKey> GetSignerAsync(ValidityPeriod validity, CancellationToken ct)
    {
        var keys = await _keys.GetAsync(ct).ConfigureAwait(false);
        try
        {
            return FindSigner(keys, validity);
        }
        catch (InvalidOperationException e)
        {
            throw RefusedException.Unavailable(e.Message);
        }
    }

    private static CertifiedKey FindSigner(KeySet keys, ValidityPeriod validity)
    {
        var signer = keys.Current(validity.Signed);
        var certificate = Certificates.Read(signer.CertificateDer);
        if (certificate.Host is not null) throw new InvalidOperationException("A site's certificate cannot be used by an issuer.");
        if (certificate.NotBefore > validity.Signed || certificate.NotAfter < validity.ValidUntil)
            throw new InvalidOperationException("The current certificate ends before the credentials would.");
        return signer;
    }

    /// <summary>If this fails too, the user can get one batch fewer today.</summary>
    private async Task GiveBackQuietlyAsync(byte[] batch)
    {
        try
        {
            await _grants.GiveBackAsync(batch).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private async Task<ProtocolReply> ReplyAsync(Func<Task<JsonObject>> handle, CancellationToken ct)
    {
        try
        {
            return new ProtocolReply(200, HttpText.Json, (await handle().ConfigureAwait(false)).ToJsonString());
        }
        catch (RefusedException e)
        {
            return Refuse(e);
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            // Otherwise only the type: the message comes from other code, and could hold a user's data.
            return Refuse(RefusedException.Unavailable(e is SigningKeyException ? e.Message : $"Something the issuer depends on failed with {e.GetType().Name}."));
        }
    }

    private ProtocolReply Refuse(RefusedException refusal)
    {
        try
        {
            _onRefused?.Invoke(new IssuerRefusal(refusal.Error, refusal.Message) { IsFault = refusal.Status >= 500 });
        }
        catch (Exception) { } // A failing log must not change the reply.
        return new ProtocolReply(refusal.Status, HttpText.Json, new JsonObject { ["error"] = refusal.Error }.ToJsonString());
    }

    private static string NewSecret() => Base64Url.Encode(RandomNumberGenerator.GetBytes(SecretSize));

    private static void RequireUserId(string userId)
    {
        ArgumentNullException.ThrowIfNull(userId);
        // Text with half a surrogate pair would be stored as another text.
        if (userId.Length is < 1 or > MaxUserIdLength || !RuleLimits.IsWellFormed(userId)) throw new ArgumentException("The user ID is 1 to 256 characters of valid text.", nameof(userId));
    }

    private static OpenIdIssuerOptions Validate(OpenIdIssuerOptions options)
    {
        if (!TrustList.IsIssuerId(options.IssuerId))
            throw new ArgumentException("IssuerId must be an HTTPS address with no path, final slash or final dot, such as https://id.example.", nameof(options));
        if (options.IssuerId.Length > TrustList.MaxTextLength) throw new ArgumentException($"IssuerId has at most {TrustList.MaxTextLength} characters.", nameof(options));
        ArgumentException.ThrowIfNullOrEmpty(options.NonceSecretName, nameof(options));
        Fact[] facts = [.. options.Facts ?? []];
        if (facts.Length == 0 || facts.Contains(null!)) throw new ArgumentException("Give at least one fact.", nameof(options));
        if (facts.DistinctBy(f => f.Id).Count() != facts.Length) throw new ArgumentException("Two facts have the same name.", nameof(options));
        if (options.LifetimeWeeks is < 1 or > 12) throw new ArgumentException("LifetimeWeeks is 1 to 12.", nameof(options));
        if (options.MaxBatchSize is < 1 or > 100) throw new ArgumentException("MaxBatchSize is 1 to 100.", nameof(options));
        if (options.MaxBatchesPerDay is < 1 or > 1000) throw new ArgumentException("MaxBatchesPerDay is 1 to 1000.", nameof(options));
        if (options.RefillLifetime < TimeSpan.FromHours(1) || options.RefillLifetime > TimeSpan.FromDays(366))
            throw new ArgumentException("RefillLifetime is 1 hour to 366 days.", nameof(options));
        return options with { Facts = facts };
    }
}
