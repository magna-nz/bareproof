using Bareproof.Core;

namespace Bareproof.Issuer;

public sealed class IssuanceRefusedException(string message) : Exception(message);

public sealed record IssuerOptions
{
    public required string IssuerId { get; init; }

    /// <summary>Whole days a credential lasts. Short, because expiry is the only form of revocation.</summary>
    public int CredentialLifetimeDays { get; init; } = 14;
    public int MaxBatchSize { get; init; } = 20;
    public TimeSpan ChallengeLifetime { get; init; } = TimeSpan.FromMinutes(5);
}

/// <summary>Signs batches of one-time credentials for users your application has already checked.</summary>
public sealed class CredentialIssuer
{
    private readonly IssuerOptions _options;
    private readonly IReadOnlyList<IIssuerSigningKey> _keys;
    private readonly ISingleUseStore _challenges;
    private readonly TimeProvider _clock;
    private readonly ChallengeScope _scope;

    /// <param name="keys">Signing keys, newest first. The first is used to sign; keep older ones listed so their credentials still verify.</param>
    public CredentialIssuer(IssuerOptions options, IReadOnlyList<IIssuerSigningKey> keys, ISingleUseStore challenges, TimeProvider? clock = null)
    {
        Protocol.RequireName(options.IssuerId, "Issuer ID");
        Protocol.RequireLifetimeDays(options.CredentialLifetimeDays);
        Protocol.RequireChallengeLifetime(options.ChallengeLifetime);
        if (options.MaxBatchSize is < 1 or > Protocol.MaxBatchSize) throw new ArgumentException($"Batch size must be 1-{Protocol.MaxBatchSize}.");
        if (keys.Count is < 1 or > IssuerKeySet.MaxKeys) throw new ArgumentException($"Provide 1-{IssuerKeySet.MaxKeys} signing keys.");
        (_options, _keys, _challenges, _clock) = (options, keys, challenges, clock ?? TimeProvider.System);
        _scope = new ChallengeScope("issuer", options.IssuerId);
    }

    /// <summary>Publish this to clients and verifiers.</summary>
    public IssuerKeySet PublicKeys => new(_options.IssuerId, _options.CredentialLifetimeDays, _keys.Select(k => k.Public).ToArray());

    /// <summary>Step 1. Call only after signing the user in and checking that <paramref name="approvedClaim"/> is true of them.</summary>
    /// <param name="sessionId">The user's authenticated session. The same value is required in step 2.</param>
    public async Task<byte[]> BeginAsync(string sessionId, string approvedClaim, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        Protocol.RequireName(approvedClaim, "Claim");
        var challenge = new IssuanceChallenge(_options.IssuerId, System.Security.Cryptography.RandomNumberGenerator.GetBytes(Protocol.NonceSize));
        await _challenges.PutAsync(_scope.Owner(sessionId), _scope.Key(challenge.Nonce), Pending(sessionId, approvedClaim),
            _clock.GetUtcNow() + _options.ChallengeLifetime, ct);
        return challenge.Encode();
    }

    /// <summary>Step 2. Checks the device keys and returns the signed batch.</summary>
    public async Task<byte[]> CompleteAsync(string sessionId, byte[] requestBytes, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        ArgumentNullException.ThrowIfNull(requestBytes);
        IssuanceRequest request;
        try { request = IssuanceRequest.Decode(requestBytes); }
        catch (MalformedMessageException e) { throw new IssuanceRefusedException(e.Message); }

        var pending = await _challenges.TakeAsync(_scope.Key(request.Nonce), ct)
            ?? throw new IssuanceRefusedException("Challenge is unknown, expired or already used.");
        if (!pending.AsSpan().SequenceEqual(Pending(sessionId, request.Claim)))
            throw new IssuanceRefusedException("Session or claim does not match what was approved.");
        if (request.Keys.Count > _options.MaxBatchSize)
            throw new IssuanceRefusedException("Too many keys requested.");
        if (request.Keys.Select(k => Convert.ToHexString(k.PublicKey)).Distinct().Count() != request.Keys.Count)
            throw new IssuanceRefusedException("Each credential needs its own device key.");

        var challenge = new IssuanceChallenge(_options.IssuerId, request.Nonce);
        foreach (var key in request.Keys)
            if (!MlDsa65.Verify(key.PublicKey, challenge.TranscriptFor(request.Claim, key.PublicKey), key.Signature, SignaturePurpose.Enrollment))
                throw new IssuanceRefusedException("Device key proof is invalid.");

        var expiresAt = Protocol.ExpiryFor(_clock.GetUtcNow().ToUnixTimeSeconds(), _options.CredentialLifetimeDays);
        var signingKey = _keys[0];
        if (expiresAt > signingKey.Public.NotAfter)
            throw new InvalidOperationException("The signing key expires before the credentials would. Rotate it.");

        var credentials = new List<Credential>(request.Keys.Count);
        foreach (var key in request.Keys)
        {
            var body = Credential.SignedBytes(_options.IssuerId, signingKey.Public.KeyId, request.Claim, key.PublicKey, expiresAt);
            credentials.Add(new Credential(_options.IssuerId, signingKey.Public.KeyId, request.Claim, key.PublicKey, expiresAt,
                await signingKey.SignCredentialAsync(body, ct)));
        }
        return new IssuanceResponse(credentials).Encode();
    }

    private static byte[] Pending(string sessionId, string claim) =>
        new WireWriter().Bytes(ChallengeScope.HashSession(sessionId)).Text(claim).ToArray();
}
