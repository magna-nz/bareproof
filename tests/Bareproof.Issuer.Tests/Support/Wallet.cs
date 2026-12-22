using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using Bareproof.Core;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;
using Bareproof.Core.Rules;
using Bareproof.Issuer.OpenId;

namespace Bareproof.Issuer.Tests.Support;

/// <summary>Sends correct requests, unless a test changes a part first.</summary>
internal sealed class Wallet(World world)
{
    public const string FormType = "application/x-www-form-urlencoded";
    public const string CodeGrant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

    public SoftwareSigningKey DpopKey { get; } = NewKey();
    public string? AccessToken { get; set; }
    public string? RefreshToken { get; set; }
    public OpenIdIssuer Issuer { get; set; } = world.Issuer;

    public static SoftwareSigningKey NewKey() => new(MlDsa.GenerateSeed());

    public static (string Code, JsonElement Offer) ReadOffer(CredentialOffer offer)
    {
        var json = JsonElement.Parse(HttpUtility.ParseQueryString(new Uri(offer.Link).Query)["credential_offer"]!);
        return (json.GetProperty("grants").GetProperty(CodeGrant).GetProperty("pre-authorized_code").GetString()!, json);
    }

    public async Task<CredentialOffer> OfferAsync(bool withCode = true, Fact? fact = null) =>
        (await world.Issuer.CreateOfferAsync(World.User, (fact ?? World.Over18).Id, withCode))!;

    public static Dictionary<string, string> CodeForm(CredentialOffer offer)
    {
        var form = new Dictionary<string, string> { ["grant_type"] = CodeGrant, ["pre-authorized_code"] = ReadOffer(offer).Code };
        if (offer.TransactionCode is not null) form["tx_code"] = offer.TransactionCode;
        return form;
    }

    public async Task<ProtocolReply> SendTokenAsync(Dictionary<string, string> form, Jwt? dpop = null, string? contentType = FormType) =>
        await Issuer.TokenAsync(contentType, Encode(form), [await (dpop ?? TokenDpop()).SignAsync(DpopKey)]);

    public static byte[] Encode(Dictionary<string, string> form) => new FormUrlEncodedContent(form).ReadAsByteArrayAsync().Result;

    /// <summary>Trades an offer for tokens, and keeps them.</summary>
    public async Task<ProtocolReply> RedeemAsync(CredentialOffer offer) => Keep(await SendTokenAsync(CodeForm(offer)));

    public async Task<ProtocolReply> RefillAsync(string? refreshToken = null) =>
        Keep(await SendTokenAsync(new() { ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken ?? RefreshToken! }));

    private ProtocolReply Keep(ProtocolReply reply)
    {
        if (reply.Status == 200)
        {
            var json = JsonElement.Parse(reply.Body);
            AccessToken = json.GetProperty("access_token").GetString();
            if (json.TryGetProperty("refresh_token", out var refresh)) RefreshToken = refresh.GetString();
        }
        return reply;
    }

    public Jwt TokenDpop() => Dpop("/token");
    public Jwt CredentialDpop()
    {
        var jwt = Dpop("/credential");
        jwt.Claims["ath"] = Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(AccessToken!)));
        return jwt;
    }

    private Jwt Dpop(string path) => new("dpop+jwt", new()
    {
        ["htm"] = "POST", ["htu"] = World.IssuerId + path, ["iat"] = world.Clock.Now.ToUnixTimeSeconds(), ["jti"] = Guid.NewGuid().ToString(),
    });

    public async Task<string> NonceAsync() => JsonElement.Parse((await Issuer.CreateNonceAsync()).Body).GetProperty("c_nonce").GetString()!;

    public Jwt Proof(string nonce) => new("openid4vci-proof+jwt", new()
    {
        ["aud"] = World.IssuerId, ["iat"] = world.Clock.Now.ToUnixTimeSeconds(), ["nonce"] = nonce,
    });

    public async Task<JsonObject> BodyAsync(int count = 2, Fact? fact = null)
    {
        var nonce = await NonceAsync();
        var proofs = new JsonArray();
        for (var i = 0; i < count; i++) proofs.Add((JsonNode)await Proof(nonce).SignAsync(NewKey()));
        return BodyFor(proofs, fact);
    }

    public static JsonObject BodyFor(JsonArray proofs, Fact? fact = null) =>
        new() { ["credential_configuration_id"] = (fact ?? World.Over18).Id, ["proofs"] = new JsonObject { ["jwt"] = proofs } };

    public async Task<ProtocolReply> SendCredentialAsync(JsonObject? body = null, Jwt? dpop = null, string contentType = "application/json", string? authorization = null) =>
        await Issuer.CredentialAsync(contentType, Encoding.UTF8.GetBytes((body ?? await BodyAsync()).ToJsonString()),
            [authorization ?? $"DPoP {AccessToken}"], [await (dpop ?? CredentialDpop()).SignAsync(DpopKey)]);

    /// <summary>A wallet that already has its tokens.</summary>
    public static async Task<Wallet> ReadyAsync(World world, Fact? fact = null)
    {
        var wallet = new Wallet(world);
        var reply = await wallet.RedeemAsync(await wallet.OfferAsync(fact: fact));
        Assert.Equal(200, reply.Status);
        return wallet;
    }
}

/// <summary>A JWT that a test can change before it is signed.</summary>
internal sealed class Jwt(string type, JsonObject claims)
{
    public string Type { get; set; } = type;
    public JsonObject Claims { get; } = claims;
    /// <summary>The key to put in the header. Null for the signer's own.</summary>
    public JsonNode? Jwk { get; set; }
    public bool LeaveOutKey { get; set; }
    public Func<string, string>? Change { get; set; }

    public async Task<string> SignAsync(ISigningKey key)
    {
        var header = LeaveOutKey ? new JsonObject() : new JsonObject { ["jwk"] = Jwk ?? Core.Jose.Jwk.FromPublicKey(key.PublicKey) };
        var text = await SignedJwt.CreateAsync(key, Type, header, Claims);
        return Change is null ? text : Change(text);
    }

    public Jwt With(string claim, JsonNode? value)
    {
        if (value is null) Claims.Remove(claim);
        else Claims[claim] = value;
        return this;
    }

    /// <summary>Changes one character in the middle of the signature.</summary>
    public static string DamageSignature(string jwt)
    {
        var index = jwt.LastIndexOf('.') + 100;
        return $"{jwt[..index]}{(jwt[index] == 'A' ? 'B' : 'A')}{jwt[(index + 1)..]}";
    }
}

internal static class Replies
{
    public static void AssertError(this ProtocolReply reply, string error, int status = 400)
    {
        Assert.Equal(($"{{\"error\":\"{error}\"}}", status, "application/json"), (reply.Body, reply.Status, reply.ContentType));
    }

    public static JsonElement AssertOk(this ProtocolReply reply)
    {
        Assert.True(reply.Status == 200, reply.Body);
        Assert.Equal("application/json", reply.ContentType);
        return JsonElement.Parse(reply.Body);
    }
}
