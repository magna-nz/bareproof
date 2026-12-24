using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Keys;
using Bareproof.Core.Trust;

namespace Bareproof.Verifier.OpenId;

/// <summary>
/// Asks wallets for proofs over OpenID4VP 1.0 and checks them. Safe to share between requests. It never contacts an issuer.
/// Send every reply as it is, with <c>Cache-Control: no-store</c>.
/// </summary>
public sealed class OpenIdVerifier
{
    private const int MaxAnswerBytes = 128 * 1024;
    private const int MaxLargeAnswerBytes = 256 * 1024;
    private const int MaxSessionIdLength = 1024;
    private const int SecretSize = 32;
    // More than one request needs, so that two started at the same moment cannot push out each other's parts.
    private const int MaxEntriesPerSession = 30;
    private const int MaxReplaceAttempts = 10;
    private const string ClientIdPrefix = "x509_san_dns:";
    internal const int MaxBodyBytes = MaxLargeAnswerBytes;
    private static readonly TimeSpan ResultLifetime = TimeSpan.FromMinutes(2);
    private static readonly ProofResult NotAnswered = new(ProofFailure.NotAnswered, [], RelayProtected: false);

    private readonly OpenIdVerifierOptions _options;
    private readonly ITrustSource _trust;
    private readonly IKeyRing _siteKeys;
    private readonly TrialSigner _trial;
    private readonly ITransactionStore _store;
    private readonly TimeProvider _clock;
    private readonly AnswerChecker _checker;

    /// <summary>Only tests change this, because encryption cannot be broken from outside.</summary>
    internal Action CheckEncryption { get; init; } = AnswerEncryption.CheckWorks;

    /// <exception cref="ArgumentException">An option is not allowed.</exception>
    public OpenIdVerifier(OpenIdVerifierOptions options, IKeyRing siteKeys, ITrustSource trust, ITransactionStore store, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(siteKeys);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(store);
        Validate(options);
        (_options, _siteKeys, _trust, _store, _clock) = (options, siteKeys, trust, store, clock ?? TimeProvider.System);
        _checker = new AnswerChecker(trust, _clock);
        _trial = new TrialSigner(_clock);
    }

    /// <summary>Starts a proof for one browser session. It replaces the session's earlier request.</summary>
    /// <param name="sessionId">A secret that only this browser has, such as its session cookie. 1 to 1024 characters. Stored only as a hash.</param>
    /// <exception cref="InvalidOperationException">The site has no usable certificate.</exception>
    /// <exception cref="SigningKeyException">The site's signing key cannot be used now. The message is for your logs, not for visitors.</exception>
    public async Task<ProofRequest> CreateRequestAsync(string sessionId, ProofPolicy policy, ProofFlow flow, CancellationToken ct = default)
    {
        RequireSessionId(sessionId);
        ArgumentNullException.ThrowIfNull(policy);
        if (!Enum.IsDefined(flow)) throw new ArgumentOutOfRangeException(nameof(flow));

        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(_clock.GetUtcNow().ToUnixTimeSeconds());
        var expiresAt = issuedAt + _options.RequestLifetime;
        var signer = FindSigner(await _siteKeys.GetAsync(ct).ConfigureAwait(false), expiresAt);

        // Separate values, so that knowing one does not give away another.
        var (id, requestId, answerId, state, nonce) = (NewSecret(), NewSecret(), NewSecret(), NewSecret(), NewSecret());
        var requestKey = Key("request", requestId);
        var encryption = _options.EncryptAnswers ? AnswerEncryption.CreateKey() : null;
        var saved = new SavedRequest(id, policy, flow, Convert.ToHexString(Key("state", state)), Convert.ToHexString(requestKey),
            ClientIdPrefix + _options.Host, nonce, $"{_options.ResponseUriBase}/{answerId}", encryption is null ? null : ToSaved(encryption));
        var header = new JsonObject { ["x5c"] = new JsonArray(Convert.ToBase64String(signer.CertificateDer)) };
        var claims = RequestObject.Create(saved, state, encryption?.PublicJwk, issuedAt, expiresAt);
        var jwt = await SignedJwt.CreateAsync(signer.Key, RequestObject.Type, header, claims, ct).ConfigureAwait(false);

        var owner = Key("owner", sessionId);
        await ReplaceSessionAsync(owner, sessionId, new SavedSession(id, policy, flow), expiresAt + ResultLifetime, ct).ConfigureAwait(false);
        await _store.TryAddAsync(owner, Key("answer", answerId), saved.ToBytes(), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false);
        await _store.TryAddAsync(owner, requestKey, Encoding.ASCII.GetBytes(jwt), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false);

        return new ProofRequest($"openid4vp://?client_id={Uri.EscapeDataString(saved.ClientId)}&request_uri={Uri.EscapeDataString($"{_options.RequestUriBase}/{requestId}")}");
    }

    /// <summary>For health checks. Throws if a proof could not be asked for and checked now.</summary>
    /// <remarks>Makes a trial signature at most once a minute, so it can be that late to notice that a key has stopped signing.</remarks>
    public async Task CheckReadyAsync(CancellationToken ct = default)
    {
        var keys = await _siteKeys.GetAsync(ct).ConfigureAwait(false);
        CertifiedKey signer;
        try
        {
            signer = FindSigner(keys, _clock.GetUtcNow() + _options.RequestLifetime);
        }
        catch (InvalidOperationException e)
        {
            throw new SigningKeyException(e.Message, e); // So that the reason can be logged.
        }
        await _trial.CheckAsync(signer.Key, ct).ConfigureAwait(false);
        // If this machine cannot decrypt, every answer looks like a bad one from the wallet, and nothing else would say why.
        if (_options.EncryptAnswers) CheckEncryption();
        await _trust.GetAsync(ct).ConfigureAwait(false);
        await _store.GetAsync(Key("ready", NewSecret()), ct).ConfigureAwait(false);
    }

    /// <summary>For <c>GET {RequestUriBase}/{requestId}</c>.</summary>
    public async Task<ProtocolReply> GetRequestObjectAsync(string requestId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(requestId);
        try
        {
            return await _store.GetAsync(Key("request", requestId), ct).ConfigureAwait(false) is { } jwt
                ? new ProtocolReply(200, RequestObject.ContentType, Encoding.ASCII.GetString(jwt))
                : Error(404, "invalid_request");
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    /// <summary>For <c>POST {ResponseUriBase}/{answerId}</c>. Do not read more than 256 KiB of the body, or wait long for it.</summary>
    /// <param name="contentType">The header as sent. Join repeated ones with a comma.</param>
    public async Task<ProtocolReply> ReceiveAnswerAsync(string answerId, string? contentType, ReadOnlyMemory<byte> body, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(answerId);
        try
        {
            if (!HttpText.IsType(contentType, HttpText.Form) || body.Length > MaxLargeAnswerBytes) return Error(400, "invalid_request");
            var answerKey = Key("answer", answerId);
            if (await _store.GetAsync(answerKey, ct).ConfigureAwait(false) is not { } bytes) return Error(400, "invalid_request");
            var request = SavedRequest.Read(bytes);
            if (ReadAnswer(request, body.Span) is not { } answer) return Error(400, "invalid_request");

            // From here on the answer may be used up, so finish even if the wallet hangs up.
            ct.ThrowIfCancellationRequested();
            ct = CancellationToken.None;
            // Only one answer gets past this line, and it is used up whatever it proves.
            if (await _store.TakeAsync(answerKey, ct).ConfigureAwait(false) is null) return Error(400, "invalid_request");
            await _store.TakeAsync(Convert.FromHexString(request.RequestKey), ct).ConfigureAwait(false);

            var result = answer.IsError
                ? new ProofResult(ProofFailure.Declined, [], request.Flow == ProofFlow.SameDevice)
                : await _checker.CheckAsync(request, answer.VpToken, ct).ConfigureAwait(false);
            var responseCode = request.Flow == ProofFlow.SameDevice ? NewSecret() : null;
            await _store.TryAddAsync(Key("result-owner", request.Id), ResultKey(request.Id, responseCode), SavedResult.ToBytes(result),
                _clock.GetUtcNow() + ResultLifetime, ct: ct).ConfigureAwait(false);

            // The same for a good and a bad proof, so that a wallet cannot try out what is accepted.
            var reply = new JsonObject();
            if (responseCode is not null) reply["redirect_uri"] = $"{_options.ReturnUri}#response_code={responseCode}";
            return new ProtocolReply(200, HttpText.Json, reply.ToJsonString());
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return Error(503, "temporarily_unavailable");
        }
    }

    /// <summary>
    /// The result, once. <see cref="ProofFailure.NotAnswered"/> also covers a wrong session, policy or code, an expired request, and a result
    /// already read. Those leave an unread result in place.
    /// </summary>
    /// <param name="required">What this page needs. It must equal the policy the request was made with.</param>
    /// <param name="responseCode">Required for a same-device proof. Null for one from another device.</param>
    public async Task<ProofResult> CompleteAsync(string sessionId, ProofPolicy required, string? responseCode, CancellationToken ct = default)
    {
        RequireSessionId(sessionId);
        ArgumentNullException.ThrowIfNull(required);
        if (await _store.GetAsync(Key("session", sessionId), ct).ConfigureAwait(false) is not { } bytes) return NotAnswered;
        var session = SavedSession.Read(bytes);
        if (!session.Policy.Equals(required)) return NotAnswered;
        if (session.Flow == ProofFlow.SameDevice != responseCode is not null) return NotAnswered;

        // The code is part of the key, so a wrong one finds nothing. Not cancelled half way, because the result can be read only once.
        ct.ThrowIfCancellationRequested();
        return await _store.TakeAsync(ResultKey(session.RequestId, responseCode), CancellationToken.None).ConfigureAwait(false) is { } result ? SavedResult.Read(result) : NotAnswered;
    }

    private sealed record Answer(bool IsError, JsonElement? VpToken);

    /// <summary>Null if the form is malformed, cannot be decrypted or has the wrong state. None of that uses up the request.</summary>
    private Answer? ReadAnswer(SavedRequest request, ReadOnlySpan<byte> body)
    {
        var isLarge = request.Key is not null || request.Policy.Groups.Sum(g => g.Count) > 1;
        var maxBytes = isLarge ? MaxLargeAnswerBytes : MaxAnswerBytes;
        try
        {
            var form = HttpText.ParseForm(body, maxBytes);
            if (form.TryGetValue("response", out var encrypted))
            {
                if (request.Key is null || form.ContainsKey("vp_token") || form.ContainsKey("error")) return null;
                var content = StrictJson.ParseObject(AnswerEncryption.Decrypt(request.Key.PrivateKey, request.Key.Id, encrypted, maxBytes), maxBytes);
                if (!IsState(request, StrictJson.Text(content, "state"))) return null;
                var hasError = content.TryGetProperty("error", out _);
                var hasToken = content.TryGetProperty("vp_token", out var token);
                return hasError == hasToken ? null : new Answer(hasError, hasToken ? token : null);
            }

            if (!IsState(request, form.GetValueOrDefault("state"))) return null;
            var hasPlainToken = form.TryGetValue("vp_token", out var plain);
            if (form.ContainsKey("error") == hasPlainToken) return null;
            if (!hasPlainToken) return new Answer(true, null); // An error may be sent unencrypted, as the standard says.
            return request.Key is null ? new Answer(false, ParseToken(plain!)) : null;
        }
        catch (Exception e) when (e is MalformedFormException or MalformedJoseException)
        {
            return null;
        }
    }

    /// <summary>Null if it is not a JSON object, which the checks report as malformed.</summary>
    private static JsonElement? ParseToken(string text)
    {
        try
        {
            return StrictJson.ParseObject(Encoding.UTF8.GetBytes(text), MaxLargeAnswerBytes);
        }
        catch (MalformedJoseException)
        {
            return null;
        }
    }

    private bool IsState(SavedRequest request, string? state) =>
        state is not null && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(request.StateHash), Key("state", state));

    /// <summary>Makes this the session's only request. If two start together, one of them wins.</summary>
    private async Task ReplaceSessionAsync(byte[] owner, string sessionId, SavedSession session, DateTimeOffset expiresAt, CancellationToken ct)
    {
        for (var i = 0; i < MaxReplaceAttempts; i++)
        {
            await _store.RemoveOwnerAsync(owner, ct).ConfigureAwait(false);
            if (await _store.TryAddAsync(owner, Key("session", sessionId), session.ToBytes(), expiresAt, MaxEntriesPerSession, ct).ConfigureAwait(false)) return;
        }
        throw new InvalidOperationException("Too many requests were started for this session at the same time.");
    }

    private CertifiedKey FindSigner(KeySet keys, DateTimeOffset until)
    {
        var signer = keys.Current(_clock.GetUtcNow());
        var certificate = Certificates.Read(signer.CertificateDer);
        if (certificate.Host != _options.Host) throw new InvalidOperationException("The site's current certificate is for another host.");
        if (certificate.NotAfter < until) throw new InvalidOperationException("The site's current certificate has ended, or ends before the request would.");
        return signer;
    }

    private byte[] ResultKey(string requestId, string? responseCode) =>
        responseCode is null ? Key("result", requestId) : Key("result", requestId, responseCode);

    private byte[] Key(params string[] parts) => StoreKey.Hash(["bareproof-verifier", _options.Host, .. parts]);

    private static SavedKey ToSaved(AnswerKey key) =>
        new(key.PublicJwk["kid"]!.GetValue<string>(), key.PrivateKeyPkcs8, AnswerEncryption.Thumbprint(JsonElement.Parse(key.PublicJwk.ToJsonString())));

    private static string NewSecret() => Base64Url.Encode(RandomNumberGenerator.GetBytes(SecretSize));

    private static ProtocolReply Error(int status, string error) => new(status, HttpText.Json, new JsonObject { ["error"] = error }.ToJsonString());

    private static void RequireSessionId(string sessionId)
    {
        ArgumentNullException.ThrowIfNull(sessionId);
        if (sessionId.Length is < 1 or > MaxSessionIdLength) throw new ArgumentException("The session ID is 1 to 1024 characters.", nameof(sessionId));
    }

    private static void Validate(OpenIdVerifierOptions options)
    {
        if (!Certificates.IsHost(options.Host)) throw new ArgumentException("Host must be a DNS name in lower case, such as shop.example.", nameof(options));
        if (!IsHttps(options.ResponseUriBase, out var response) || response!.Query.Length > 0 || options.ResponseUriBase.EndsWith('/'))
            throw new ArgumentException("ResponseUriBase must be an HTTPS address with no query, fragment or final slash.", nameof(options));
        if (response.Host != options.Host) throw new ArgumentException("ResponseUriBase must be on Host. Wallets refuse anything else.", nameof(options));
        if (!IsHttps(options.RequestUriBase, out var request) || request!.Query.Length > 0 || options.RequestUriBase.EndsWith('/'))
            throw new ArgumentException("RequestUriBase must be an HTTPS address with no query, fragment or final slash.", nameof(options));
        if (!IsHttps(options.ReturnUri, out _)) throw new ArgumentException("ReturnUri must be an HTTPS address with no fragment.", nameof(options));
        if (options.RequestLifetime < TimeSpan.FromSeconds(30) || options.RequestLifetime > TimeSpan.FromMinutes(15))
            throw new ArgumentException("RequestLifetime is 30 seconds to 15 minutes.", nameof(options));
    }

    private static bool IsHttps(string? text, out Uri? uri) =>
        Uri.TryCreate(text, UriKind.Absolute, out uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 && !text!.Contains('#');
}
