namespace Bareproof.Issuer.OpenId;

/// <summary>Ends a request with one of the errors in section 6. The detail must not hold codes, tokens, keys or attributes.</summary>
internal sealed class RefusedException(string error, string detail, int status = 400) : Exception(detail)
{
    public string Error { get; } = error;
    public int Status { get; } = status;

    public static RefusedException Unavailable(string detail) => new("temporarily_unavailable", detail, 503);
    public static RefusedException InvalidRequest(string detail) => new("invalid_request", detail);
    public static RefusedException InvalidGrant(string detail) => new("invalid_grant", detail);
    public static RefusedException InvalidToken(string detail) => new("invalid_token", detail, 401);
    public static RefusedException InvalidProof(string detail) => new("invalid_proof", detail);
    public static RefusedException InvalidNonce(string detail) => new("invalid_nonce", detail);
    public static RefusedException InvalidCredentialRequest(string detail) => new("invalid_credential_request", detail);
}
