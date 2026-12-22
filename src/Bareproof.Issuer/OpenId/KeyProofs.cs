using Bareproof.Core;
using Bareproof.Core.Jose;

namespace Bareproof.Issuer.OpenId;

/// <summary>The wallet's proofs that it holds the keys it wants credentials for.</summary>
/// <param name="PublicKeys">In the order they were sent.</param>
/// <param name="Nonce">The same in every proof, but not checked yet.</param>
internal sealed record KeyProofs(IReadOnlyList<byte[]> PublicKeys, string Nonce)
{
    /// <param name="dpopKey">May not be used for a credential too, or the credential could be linked to this visit.</param>
    public static KeyProofs Check(IReadOnlyList<string> proofs, int maxBatchSize, string issuerId, byte[] dpopKey, DateTimeOffset now)
    {
        if (proofs.Count < 1 || proofs.Count > maxBatchSize) throw RefusedException.InvalidProof($"There must be 1 to {maxBatchSize} proofs.");

        var seen = new HashSet<string> { Convert.ToHexString(dpopKey) };
        var keys = new List<byte[]>();
        string? nonce = null;
        foreach (var compact in proofs)
        {
            SignedJwt jwt;
            byte[] key;
            try
            {
                jwt = SignedJwt.Parse(compact, "openid4vci-proof+jwt", Dpop.MaxJwtChars);
                key = Jwk.ToPublicKey(jwt.Header.TryGetProperty("jwk", out var jwk) ? jwk : throw RefusedException.InvalidProof("A proof has no key."));
            }
            catch (MalformedJoseException e)
            {
                throw RefusedException.InvalidProof($"A proof is malformed. {e.Message}");
            }

            if (!seen.Add(Convert.ToHexString(key))) throw RefusedException.InvalidProof("A key is repeated, or is also the DPoP key.");
            if (!jwt.Verify(key)) throw RefusedException.InvalidProof("A proof's signature is wrong.");
            if (StrictJson.Text(jwt.Claims, "aud") != issuerId) throw RefusedException.InvalidProof("A proof is for another issuer.");
            if (JsonFields.Time(jwt.Claims, "iat") is not { } issuedAt || !Dpop.IsRecent(issuedAt, now)) throw RefusedException.InvalidProof("A proof is too old, or from the future.");
            if (StrictJson.Text(jwt.Claims, "nonce") is not { } proofNonce) throw RefusedException.InvalidProof("A proof has no nonce.");
            if (nonce is not null && proofNonce != nonce) throw RefusedException.InvalidNonce("The proofs have different nonces.");
            nonce = proofNonce;
            keys.Add(key);
        }
        return new KeyProofs(keys, nonce!);
    }
}
