using Bareproof.Core;

namespace Bareproof.Client;

public sealed class EnrollmentFailedException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The request is invalid, expired, or came from somewhere other than where the user is.</summary>
public sealed class RequestRejectedException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>No unused credential matches. Get more: one is never shown twice, because that would make the user trackable.</summary>
public sealed class OutOfCredentialsException(string claim) : Exception($"No unused credential for '{claim}'.");

/// <summary>What to show the user before anything is shared.</summary>
public sealed record ConsentRequest(string Audience, string Claim);

/// <summary>Collects one-time credentials and uses them to answer requests.</summary>
public sealed class CredentialClient(IDeviceKeyStore keys, ICredentialStore credentials, TimeProvider? clock = null)
{
    private const int ClockSkewSeconds = 120;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private long Now => _clock.GetUtcNow().ToUnixTimeSeconds();

    /// <summary>Gets a batch of credentials. Do this ahead of time: refilling right after use lets an issuer guess where you were.</summary>
    /// <param name="issuer">The issuer's public keys, from a trusted source.</param>
    /// <param name="send">Posts the request to the issuer over the user's signed-in session and returns its reply.</param>
    public async Task EnrollAsync(IssuerKeySet issuer, byte[] challengeBytes, string claim, int count,
        Func<byte[], CancellationToken, Task<byte[]>> send, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, Protocol.MaxBatchSize);
        Protocol.RequireName(claim, "Claim");
        await RemoveExpiredAsync(ct);

        var startedAt = Now;
        var created = new List<DeviceKey>(count);
        var saved = false;
        try
        {
            var challenge = IssuanceChallenge.Decode(challengeBytes);
            if (challenge.IssuerId != issuer.IssuerId) throw new EnrollmentFailedException("Challenge is from a different issuer.");

            var proofs = new List<DeviceKeyProof>(count);
            for (var i = 0; i < count; i++)
            {
                var key = await keys.CreateAsync(ct);
                created.Add(key);
                proofs.Add(new DeviceKeyProof(key.PublicKey,
                    await keys.SignAsync(key.Handle, challenge.TranscriptFor(claim, key.PublicKey), SignaturePurpose.Enrollment, ct)));
            }

            var reply = await send(new IssuanceRequest(challenge.Nonce, claim, proofs).Encode(), ct);
            var issued = IssuanceResponse.Decode(reply).Credentials;
            if (issued.Count != count) throw new EnrollmentFailedException("Issuer returned the wrong number of credentials.");

            for (var i = 0; i < count; i++) CheckIssued(issuer, issued[i], issued[0], created[i], claim, startedAt);
            await credentials.AddAsync(created.Zip(issued, (key, credential) => new StoredCredential(key.Handle, credential)).ToArray(), ct);
            saved = true;
        }
        catch (MalformedMessageException e) { throw new EnrollmentFailedException("Issuer sent an invalid message.", e); }
        finally
        {
            if (!saved) await DestroyAsync(created.Select(k => k.Handle).ToArray());
        }
    }

    /// <summary>Answers a request after the user agrees.</summary>
    /// <param name="actualAudience">Where the user really is, taken from the browser or OS and never from the request. Stops one site relaying another's request.</param>
    /// <param name="askUser">Shows the consent prompt and returns true if the user agrees.</param>
    public async Task<byte[]> PresentAsync(byte[] requestBytes, string actualAudience,
        Func<ConsentRequest, CancellationToken, Task<bool>> askUser, CancellationToken ct = default)
    {
        PresentationRequest request;
        try { request = PresentationRequest.Decode(requestBytes); }
        catch (MalformedMessageException e) { throw new RequestRejectedException("Request is not valid.", e); }

        if (!string.Equals(request.Audience, actualAudience, StringComparison.Ordinal))
            throw new RequestRejectedException("Request is for a different site.");
        RejectIfExpired(request);
        if (!await askUser(new ConsentRequest(request.Audience, request.Claim), ct)) throw new OperationCanceledException("The user declined.");
        RejectIfExpired(request); // They may have taken a while to answer.

        var stored = await credentials.TakeAsync(request.Claim, request.AcceptedIssuers, Now, ct) ?? throw new OutOfCredentialsException(request.Claim);
        try
        {
            var signature = await keys.SignAsync(stored.KeyHandle, request.TranscriptFor(stored.Credential), SignaturePurpose.Presentation, ct);
            return new PresentationResponse(request.Nonce, stored.Credential, signature).Encode();
        }
        finally { await DestroyAsync([stored.KeyHandle]); }
    }

    /// <summary>Unused, unexpired credentials left for a claim.</summary>
    public Task<int> CountAsync(string claim, CancellationToken ct = default) => credentials.CountAsync(claim, Now, ct);

    /// <summary>Destroys the keys of expired credentials, then forgets them. Anything interrupted is retried next time.</summary>
    public async Task RemoveExpiredAsync(CancellationToken ct = default)
    {
        var expired = await credentials.GetExpiredAsync(Now, ct);
        if (expired.Count > 0) await DestroyAsync(expired);
    }

    // Keys go first: a credential whose key could not be destroyed stays listed (and unusable) for the next cleanup.
    // Failures are not thrown, because they must not hide a finished response or stop the other keys being destroyed.
    private async Task DestroyAsync(IReadOnlyList<string> handles)
    {
        var destroyed = new HashSet<string>();
        foreach (var handle in handles)
        {
            try { await keys.DeleteAsync(handle, CancellationToken.None); destroyed.Add(handle); }
            catch (Exception) { /* Carry on with the rest. */ }
        }
        try { await credentials.RemoveAsync(destroyed, CancellationToken.None); }
        catch (Exception) { /* Still listed, so the next cleanup retries. */ }
    }

    private void RejectIfExpired(PresentationRequest request)
    {
        if (request.ExpiresAt + ClockSkewSeconds <= Now) throw new RequestRejectedException("Request has expired.");
    }

    // Also refuses anything that would mark out this user, since an issuer could hide a tag in a field that varies.
    private void CheckIssued(IssuerKeySet issuer, Credential credential, Credential first, DeviceKey key, string claim, long startedAt)
    {
        if (credential.Claim != claim || !credential.DevicePublicKey.AsSpan().SequenceEqual(key.PublicKey))
            throw new EnrollmentFailedException("Credential does not match what was requested.");
        // Only the published expiry for today is allowed. Two days qualify if midnight passed during enrollment.
        var earliest = Protocol.ExpiryFor(startedAt - ClockSkewSeconds, issuer.CredentialLifetimeDays);
        var latest = Protocol.ExpiryFor(Now + ClockSkewSeconds, issuer.CredentialLifetimeDays);
        if ((credential.ExpiresAt != earliest && credential.ExpiresAt != latest) || credential.ExpiresAt != first.ExpiresAt
            || !credential.IssuerKeyId.AsSpan().SequenceEqual(issuer.Keys[0].KeyId))
            throw new EnrollmentFailedException("Credential has an unexpected expiry or signing key, which could be used to track the user. "
                + "If the issuer is honest, refresh its key set and check this device's clock.");
        if (!issuer.HasSigned(credential)) throw new EnrollmentFailedException("Issuer signature is invalid.");
    }
}
