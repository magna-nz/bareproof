using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Jose;

namespace Bareproof.Issuer.OpenId;

/// <summary>The body of a credential request, and the part of a token request that names a credential.</summary>
internal sealed record CredentialRequest(IReadOnlyList<string> Proofs)
{
    private const string CredentialType = "openid_credential";

    public static CredentialRequest Read(ReadOnlySpan<byte> body, int maxBytes, string factId)
    {
        JsonElement json;
        try
        {
            json = StrictJson.ParseObject(body, maxBytes);
        }
        catch (MalformedJoseException e)
        {
            throw RefusedException.InvalidCredentialRequest(e.Message);
        }

        var hasIdentifier = json.TryGetProperty("credential_identifier", out _);
        if (hasIdentifier == json.TryGetProperty("credential_configuration_id", out _))
            throw RefusedException.InvalidCredentialRequest("Give either credential_identifier or credential_configuration_id.");
        if (StrictJson.Text(json, hasIdentifier ? "credential_identifier" : "credential_configuration_id") != factId)
            throw new RefusedException(hasIdentifier ? "unknown_credential_identifier" : "unknown_credential_configuration", "The token is for another credential.");

        if (!json.TryGetProperty("proofs", out var proofs)) throw RefusedException.InvalidProof("There are no proofs.");
        if (proofs.ValueKind != JsonValueKind.Object || proofs.EnumerateObject().Count() != 1
            || !proofs.TryGetProperty("jwt", out var list) || list.ValueKind != JsonValueKind.Array || list.EnumerateArray().Any(p => p.ValueKind != JsonValueKind.String))
            throw RefusedException.InvalidProof("The proofs must be a list of JWTs, and nothing else.");
        return new CredentialRequest([.. list.EnumerateArray().Select(p => p.GetString()!)]);
    }

    /// <summary>The credential it asks for.</summary>
    public static string ReadAuthorizationDetails(string text)
    {
        try
        {
            // Our parser takes an object, so put the list inside one. Text that closes it early leaves more than one field.
            var json = StrictJson.ParseObject(Encoding.UTF8.GetBytes($$"""{"list":{{text}}}"""), text.Length * 3 + 16);
            if (json.EnumerateObject().Count() == 1 && json.GetProperty("list") is { ValueKind: JsonValueKind.Array } list && list.GetArrayLength() == 1
                && StrictJson.Text(list[0], "type") == CredentialType && StrictJson.Text(list[0], "credential_configuration_id") is { } id) return id;
        }
        catch (MalformedJoseException) { }
        throw RefusedException.InvalidRequest("authorization_details must name one credential.");
    }

    public static JsonArray WriteAuthorizationDetails(string factId) => new(new JsonObject
    {
        ["type"] = CredentialType,
        ["credential_configuration_id"] = factId,
        ["credential_identifiers"] = new JsonArray(factId),
    });
}
