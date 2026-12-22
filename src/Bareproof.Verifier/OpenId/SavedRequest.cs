using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Jose;
using Bareproof.Core.Mdoc;

namespace Bareproof.Verifier.OpenId;

/// <summary>The private half of an answer key, and what identifies it.</summary>
internal sealed record SavedKey(string Id, byte[] PrivateKey, byte[] Thumbprint);

/// <summary>What the site remembers about a request it made. An answer is checked against this, and never against what the answer says.</summary>
/// <param name="Id">Ties the result to the browser session. Never leaves the site.</param>
/// <param name="StateHash">Hex.</param>
/// <param name="RequestKey">The store key of the signed request, to delete once it is answered. Hex.</param>
/// <param name="Key">Null if answers are not encrypted.</param>
internal sealed record SavedRequest(
    string Id, ProofPolicy Policy, ProofFlow Flow, string StateHash, string RequestKey, string ClientId, string Nonce, string ResponseUri, SavedKey? Key)
{
    /// <summary>The IDs of each group's entries: <c>proof</c> if there is only one, otherwise <c>f0</c>, <c>f1</c> and so on.</summary>
    public static string[][] EntryIds(ProofPolicy policy)
    {
        if (policy.Groups is [[_]]) return [["proof"]];
        var next = 0;
        return [.. policy.Groups.Select(g => g.Select(_ => $"f{next++}").ToArray())];
    }

    public byte[] SessionTranscript() => Core.Mdoc.SessionTranscript.ForRedirect(ClientId, Nonce, Key?.Thumbprint, ResponseUri);

    public byte[] ToBytes()
    {
        var json = new JsonObject
        {
            ["id"] = Id, ["policy"] = Policy.ToJson(), ["flow"] = (int)Flow, ["state"] = StateHash, ["request"] = RequestKey,
            ["client_id"] = ClientId, ["nonce"] = Nonce, ["response_uri"] = ResponseUri,
        };
        if (Key is not null)
        {
            json["kid"] = Key.Id;
            json["key"] = Base64Url.Encode(Key.PrivateKey);
            json["thumbprint"] = Base64Url.Encode(Key.Thumbprint);
        }
        return Encoding.UTF8.GetBytes(json.ToJsonString());
    }

    public static SavedRequest Read(byte[] bytes)
    {
        var json = StrictJson.ParseObject(bytes, bytes.Length);
        string Text(string name) => json.GetProperty(name).GetString()!;
        var key = json.TryGetProperty("kid", out _) ? new SavedKey(Text("kid"), Base64Url.Decode(Text("key")), Base64Url.Decode(Text("thumbprint"))) : null;
        return new(Text("id"), ProofPolicy.FromJson(json.GetProperty("policy")), (ProofFlow)json.GetProperty("flow").GetInt32(),
            Text("state"), Text("request"), Text("client_id"), Text("nonce"), Text("response_uri"), key);
    }
}

/// <summary>A browser session's current request. A new one replaces it, and results of the old one can then no longer be found.</summary>
internal sealed record SavedSession(string RequestId, ProofPolicy Policy, ProofFlow Flow)
{
    public byte[] ToBytes() =>
        Encoding.UTF8.GetBytes(new JsonObject { ["id"] = RequestId, ["policy"] = Policy.ToJson(), ["flow"] = (int)Flow }.ToJsonString());

    public static SavedSession Read(byte[] bytes)
    {
        var json = StrictJson.ParseObject(bytes, bytes.Length);
        return new(json.GetProperty("id").GetString()!, ProofPolicy.FromJson(json.GetProperty("policy")), (ProofFlow)json.GetProperty("flow").GetInt32());
    }
}

internal static class SavedResult
{
    public static byte[] ToBytes(ProofResult result) => Encoding.UTF8.GetBytes(new JsonObject
    {
        ["failure"] = result.Failure.ToString(),
        ["relay_protected"] = result.RelayProtected,
        ["facts"] = new JsonArray([.. result.Facts.Select(f => new JsonObject { ["claim"] = ProofPolicy.ToJson(f.Claim), ["issuer"] = f.IssuerId })]),
    }.ToJsonString());

    public static ProofResult Read(byte[] bytes)
    {
        var json = StrictJson.ParseObject(bytes, bytes.Length);
        return new(Enum.Parse<ProofFailure>(json.GetProperty("failure").GetString()!),
            [.. json.GetProperty("facts").EnumerateArray().Select(f => new ProvedFact(ProofPolicy.ReadClaim(f.GetProperty("claim")), f.GetProperty("issuer").GetString()!))],
            json.GetProperty("relay_protected").GetBoolean());
    }
}
