using System.Security.Cryptography;
using Bareproof.Core;

namespace Bareproof.Verifier;

/// <summary>Why a response was rejected. Log it, but show users one generic message.</summary>
public enum VerificationFailure
{
    None, Malformed, UnknownOrUsedChallenge, WrongSession, WrongClaim, UntrustedIssuer,
    InvalidCredential, CredentialExpired, ExpiryNotAllowed, InvalidDeviceSignature,
}

/// <summary>Contains only what the verifier may learn. The device key is left out because it is a unique identifier.</summary>
public sealed record VerificationResult(VerificationFailure Failure, string? Claim = null, string? IssuerId = null)
{
    public bool IsValid => Failure == VerificationFailure.None;
}

/// <summary>An issuer you trust, and the only claims you trust it to make.</summary>
public sealed record TrustedIssuer(IssuerKeySet Keys, IReadOnlySet<string> AllowedClaims);

public sealed record VerifierOptions
{
    /// <summary>This site's exact origin, such as <c>https://shop.example</c>. Clients compare it with where they really are.</summary>
    public required string Audience { get; init; }
    public TimeSpan RequestLifetime { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>Rejects credentials that expire further ahead than this.</summary>
    public int MaxCredentialLifetimeDays { get; init; } = Protocol.MaxCredentialLifetimeDays;
}

/// <summary>Asks for one claim and checks the answer.</summary>
public sealed class CredentialVerifier
{
    private readonly VerifierOptions _options;
    private readonly IReadOnlyList<TrustedIssuer> _issuers;
    private readonly ISingleUseStore _requests;
    private readonly TimeProvider _clock;
    private readonly ChallengeScope _scope;

    public CredentialVerifier(VerifierOptions options, IReadOnlyList<TrustedIssuer> issuers, ISingleUseStore requests, TimeProvider? clock = null)
    {
        Protocol.RequireName(options.Audience, "Audience");
        Protocol.RequireLifetimeDays(options.MaxCredentialLifetimeDays);
        Protocol.RequireChallengeLifetime(options.RequestLifetime);
        if (issuers.Select(i => i.Keys.IssuerId).Distinct().Count() != issuers.Count) throw new ArgumentException("Each issuer may be listed once.");
        (_options, _issuers, _requests, _clock) = (options, issuers, requests, clock ?? TimeProvider.System);
        _scope = new ChallengeScope("verifier", options.Audience);
    }

    /// <summary>Creates a request for one claim.</summary>
    /// <param name="sessionId">The visitor's session here. The same value is required by <see cref="VerifyAsync"/>.</param>
    public async Task<byte[]> CreateRequestAsync(string sessionId, string claim, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        Protocol.RequireName(claim, "Claim");
        var accepted = _issuers.Where(i => i.AllowedClaims.Contains(claim)).Select(i => i.Keys.IssuerId).ToArray();
        if (accepted.Length is 0 or > PresentationRequest.MaxIssuers)
            throw new InvalidOperationException($"Between 1 and {PresentationRequest.MaxIssuers} trusted issuers must be allowed to make this claim.");

        var expiresAt = _clock.GetUtcNow() + _options.RequestLifetime;
        var request = new PresentationRequest(_options.Audience, claim, accepted,
            RandomNumberGenerator.GetBytes(Protocol.NonceSize), expiresAt.ToUnixTimeSeconds());
        var encoded = request.Encode();
        await _requests.PutAsync(_scope.Owner(sessionId), _scope.Key(request.Nonce),
            new WireWriter().Bytes(ChallengeScope.HashSession(sessionId)).Bytes(encoded).ToArray(), expiresAt, ct);
        return encoded;
    }

    /// <summary>Checks a response. Each request can be answered once, whether or not the answer is valid.</summary>
    /// <param name="sessionId">The same value given to <see cref="CreateRequestAsync"/>.</param>
    /// <param name="requiredClaim">What this page needs proved. An answer to a request for any other claim is rejected.</param>
    /// <param name="responseBytes">What the client sent.</param>
    /// <param name="ct">Cancels the check.</param>
    public async Task<VerificationResult> VerifyAsync(string sessionId, string requiredClaim, byte[] responseBytes, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        Protocol.RequireName(requiredClaim, "Claim");
        ArgumentNullException.ThrowIfNull(responseBytes);
        PresentationResponse response;
        try { response = PresentationResponse.Decode(responseBytes); }
        catch (MalformedMessageException) { return new(VerificationFailure.Malformed); }

        var saved = await _requests.TakeAsync(_scope.Key(response.Nonce), ct);
        if (saved is null) return new(VerificationFailure.UnknownOrUsedChallenge);
        var (sessionHash, request) = Unpack(saved);
        // The store already keeps sites apart. Checked again in case a custom one does not.
        if (request.Audience != _options.Audience) return new(VerificationFailure.UnknownOrUsedChallenge);
        if (!CryptographicOperations.FixedTimeEquals(sessionHash, ChallengeScope.HashSession(sessionId)))
            return new(VerificationFailure.WrongSession);

        var credential = response.Credential;
        if (request.Claim != requiredClaim || credential.Claim != requiredClaim) return new(VerificationFailure.WrongClaim);

        // Checked against our own trust list, not against what the client says the request accepted.
        var issuer = _issuers.FirstOrDefault(i => i.Keys.IssuerId == credential.IssuerId && i.AllowedClaims.Contains(credential.Claim));
        if (issuer is null) return new(VerificationFailure.UntrustedIssuer);
        if (!issuer.Keys.HasSigned(credential)) return new(VerificationFailure.InvalidCredential);

        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        if (credential.ExpiresAt <= now) return new(VerificationFailure.CredentialExpired);
        if (credential.ExpiresAt > now + (_options.MaxCredentialLifetimeDays + 1) * Protocol.SecondsPerDay)
            return new(VerificationFailure.ExpiryNotAllowed);

        return MlDsa65.Verify(credential.DevicePublicKey, request.TranscriptFor(credential), response.DeviceSignature, SignaturePurpose.Presentation)
            ? new(VerificationFailure.None, credential.Claim, credential.IssuerId)
            : new(VerificationFailure.InvalidDeviceSignature);
    }

    private static (byte[] SessionHash, PresentationRequest Request) Unpack(byte[] saved)
    {
        var r = new WireReader(saved);
        return (r.FixedBytes(32), PresentationRequest.Decode(r.Bytes(65_536)));
    }
}
