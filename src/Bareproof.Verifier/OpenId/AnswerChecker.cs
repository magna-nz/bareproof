using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;
using Bareproof.Core.Trust;

namespace Bareproof.Verifier.OpenId;

/// <summary>The checks of section 7, steps 2 to 7, in that order.</summary>
internal sealed class AnswerChecker(ITrustSource trust, TimeProvider clock)
{
    private sealed class FailedException(ProofFailure failure) : Exception
    {
        public ProofFailure Failure { get; } = failure;
    }

    private sealed record Shown(DeviceResponse Response, MdocClaim Claim);

    /// <summary>Never throws for something in the answer, whatever it holds.</summary>
    public async Task<ProofResult> CheckAsync(SavedRequest request, JsonElement? vpToken, CancellationToken ct)
    {
        var relayProtected = request.Flow == ProofFlow.SameDevice;
        try
        {
            return new ProofResult(ProofFailure.None, await ProveAsync(request, vpToken, ct).ConfigureAwait(false), relayProtected);
        }
        catch (FailedException e)
        {
            return new ProofResult(e.Failure, [], relayProtected);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new ProofResult(ProofFailure.Malformed, [], relayProtected); // Whatever went wrong, it is not a proof.
        }
    }

    private async Task<IReadOnlyList<ProvedFact>> ProveAsync(SavedRequest request, JsonElement? vpToken, CancellationToken ct)
    {
        var shown = Read(request.Policy, vpToken);
        if (shown.DistinctBy(s => Convert.ToHexString(s.Response.IssuerSigned.DevicePublicKey)).Count() != shown.Count)
            throw new FailedException(ProofFailure.ReusedDeviceKey);

        var trusted = await GetTrustAsync(ct).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        var transcript = request.SessionTranscript();
        return [.. shown.Select(s => Check(s, trusted, transcript, now))];
    }

    /// <summary>Every entry must parse, follow the profile and state the claim that this entry was asked for.</summary>
    private static List<Shown> Read(ProofPolicy policy, JsonElement? vpToken)
    {
        if (vpToken is not { ValueKind: JsonValueKind.Object } entries) throw new FailedException(ProofFailure.Malformed);
        var sent = entries.EnumerateObject().Select(e => e.Name).ToHashSet(StringComparer.Ordinal);
        var index = Array.FindIndex(SavedRequest.EntryIds(policy), sent.SetEquals);
        if (index < 0) throw new FailedException(ProofFailure.WrongClaim); // Not exactly the entries of one group.

        var shown = new List<Shown>();
        foreach (var (id, expected) in SavedRequest.EntryIds(policy)[index].Zip(policy.Groups[index]))
        {
            var list = entries.GetProperty(id);
            if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() != 1 || list[0].ValueKind != JsonValueKind.String)
                throw new FailedException(ProofFailure.Malformed);

            DeviceResponse response;
            MdocClaim claim;
            try
            {
                response = DeviceResponse.Parse(Base64Url.Decode(list[0].GetString()!));
                claim = response.RequireProfile();
            }
            catch (Exception e) when (e is MalformedJoseException or MalformedMdocException)
            {
                throw new FailedException(ProofFailure.Malformed);
            }
            catch (ProfileViolationException)
            {
                throw new FailedException(ProofFailure.ProfileViolation);
            }

            // The document type is written twice, once outside the issuer's signature. Both must be the one we asked for.
            if (claim != expected || response.DocType != expected.DocType) throw new FailedException(ProofFailure.WrongClaim);
            shown.Add(new Shown(response, claim));
        }
        return shown;
    }

    private async Task<TrustSnapshot> GetTrustAsync(CancellationToken ct)
    {
        try
        {
            return await trust.GetAsync(ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            throw new FailedException(ProofFailure.TrustUnavailable);
        }
    }

    private static ProvedFact Check(Shown shown, TrustSnapshot trusted, byte[] transcript, DateTimeOffset now)
    {
        var credential = shown.Response.IssuerSigned;
        var issuer = trusted.Issuers.FirstOrDefault(i => i.AllowedClaims.Contains(shown.Claim)
            && i.Issuer.Certificates.Any(c => c.AsSpan().SequenceEqual(credential.CertificateDer))) ?? throw new FailedException(ProofFailure.UntrustedIssuer);
        if (!credential.VerifyIssuer()) throw new FailedException(ProofFailure.InvalidIssuerSignature);

        var certificate = Certificates.Read(credential.CertificateDer);
        var validity = credential.Validity;
        if (now < validity.ValidFrom || now >= validity.ValidUntil || validity.Signed < certificate.NotBefore || validity.Signed > certificate.NotAfter)
            throw new FailedException(ProofFailure.NotValidNow);
        if (!shown.Response.VerifyDevice(transcript)) throw new FailedException(ProofFailure.InvalidDeviceSignature);
        return new ProvedFact(shown.Claim, issuer.Issuer.IssuerId);
    }
}
