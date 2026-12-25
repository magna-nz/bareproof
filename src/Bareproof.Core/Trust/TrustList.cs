using System.Collections.Frozen;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core.Crypto;
using Bareproof.Core.Jose;

namespace Bareproof.Core.Trust;

public sealed class MalformedTrustListException(string message) : Exception(message);

public sealed record TrustListContent(long Sequence, DateTimeOffset ExpiresAt, TrustSnapshot Snapshot);

/// <summary>Writes and reads signed trust lists (section 11). One bad entry refuses the whole list.</summary>
public static class TrustList
{
    internal const int MaxSize = 4 * 1024 * 1024;

    private const string Type = "bareproof-trust-list+jwt";
    private const string EuAgeType = "eu.europa.ec.av.1";
    private const int MaxTextLength = 255;
    private const int MaxLifetimeWeeks = 12;
    private const string Refused = "Trust list refused: ";
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    /// <exception cref="ArgumentException">Readers would refuse this list.</exception>
    public static async Task<string> CreateAsync(ISigningKey signer, string listIssuer, long sequence, TrustSnapshot content, DateTimeOffset issuedAt, DateTimeOffset expiresAt, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(content);
        var claims = new JsonObject
        {
            ["iss"] = listIssuer,
            ["sequence"] = sequence,
            ["iat"] = issuedAt.ToUnixTimeSeconds(),
            ["exp"] = expiresAt.ToUnixTimeSeconds(),
            ["issuers"] = new JsonArray([.. content.Issuers.Select(WriteIssuer)]),
            ["wallet_attesters"] = new JsonArray([.. content.WalletAttesters.Select(a =>
                new JsonObject { ["name"] = a.Name, ["jwk"] = Jwk.FromPublicKey(a.PublicKey) })]),
        };
        var jwt = await SignedJwt.CreateAsync(signer, Type, [], claims, ct).ConfigureAwait(false);
        try
        {
            Read(jwt, signer.PublicKey, listIssuer, issuedAt); // One set of rules for writing and reading.
        }
        catch (MalformedTrustListException e)
        {
            throw new ArgumentException($"Readers would refuse this list. {e.Message}", nameof(content), e);
        }
        return jwt;
    }

    /// <summary>Checks everything in section 11 except that the sequence does not go down, which needs a memory.</summary>
    /// <exception cref="MalformedTrustListException">Section 11 does not allow it.</exception>
    public static TrustListContent Read(string jwt, byte[] signerPublicKey, string listIssuer, DateTimeOffset now)
    {
        try
        {
            var parsed = SignedJwt.Parse(jwt, Type, MaxSize);
            Require(parsed.Verify(signerPublicKey), "the signature is wrong");
            return ReadClaims(parsed.Claims, listIssuer, now);
        }
        catch (Exception e) when (e is MalformedJoseException or FormatException)
        {
            throw new MalformedTrustListException($"Trust list refused: {e.Message}");
        }
    }

    /// <summary>An issuer without its facts, because the site that reads it decides those.</summary>
    internal static JsonObject WriteDescription(IssuerDescription issuer) => new()
    {
        ["issuer_id"] = issuer.IssuerId,
        ["lifetime_weeks"] = issuer.LifetimeWeeks,
        ["certificates"] = new JsonArray([.. issuer.Certificates.Select(c => (JsonNode)Convert.ToBase64String(c))]),
    };

    /// <exception cref="FormatException"></exception>
    internal static IssuerDescription ReadDescription(string text)
    {
        if (text.Length > MaxSize) throw new FormatException("The issuer's text is too long.");
        var json = new byte[text.Length];
        if (!Convert.TryFromBase64String(text, json, out var size)) throw new FormatException("The issuer's text is damaged: it is not base64.");
        try
        {
            return ReadDescription(StrictJson.ParseObject(json.AsSpan(0, size), MaxSize));
        }
        catch (Exception e) when (e is MalformedJoseException or MalformedTrustListException)
        {
            throw new FormatException($"The issuer's text is not allowed: {e.Message.Replace(Refused, "")}", e);
        }
    }

    private static JsonNode WriteIssuer(TrustedIssuer trusted)
    {
        var json = WriteDescription(trusted.Issuer);
        // Sorted, so that the same content always gives the same text.
        json["facts"] = new JsonArray([.. trusted.AllowedClaims
            .OrderBy(c => c.DocType, StringComparer.Ordinal).ThenBy(c => c.Namespace, StringComparer.Ordinal).ThenBy(c => c.Element, StringComparer.Ordinal)
            .Select(c => new JsonObject { ["doctype"] = c.DocType, ["namespace"] = c.Namespace, ["element"] = c.Element })]);
        return json;
    }

    private static TrustListContent ReadClaims(JsonElement claims, string listIssuer, DateTimeOffset now)
    {
        Require(!string.IsNullOrEmpty(listIssuer) && StrictJson.Text(claims, "iss") == listIssuer, "it is from another issuer");
        var sequence = Number(claims, "sequence");
        Require(sequence >= 0, "the sequence is negative");
        var (issuedAt, expiresAt) = (Time(claims, "iat"), Time(claims, "exp"));
        Require(issuedAt < expiresAt, "it ends before it starts");
        Require(issuedAt <= now + ClockAllowance, "it is from the future");
        Require(now < expiresAt, "it has expired");

        var issuers = Items(claims, "issuers").Select(ReadIssuer).ToArray();
        RequireDistinct(issuers.Select(i => i.Issuer.IssuerId), "an issuer is listed twice");
        Require(!ShareKey(issuers), "two issuers share a key");

        var attesters = claims.TryGetProperty("wallet_attesters", out _) ? Items(claims, "wallet_attesters").Select(ReadAttester).ToArray() : [];
        RequireDistinct(attesters.Select(a => Convert.ToHexString(a.PublicKey)), "a wallet maker's key is listed twice");

        return new TrustListContent(sequence, expiresAt, new TrustSnapshot(Array.AsReadOnly(issuers), Array.AsReadOnly(attesters)));
    }

    private static TrustedIssuer ReadIssuer(JsonElement json)
    {
        var issuer = ReadDescription(json);
        var facts = Items(json, "facts").Select(ReadFact).ToArray();
        Require(facts.Length > 0, "an issuer has no facts");
        RequireDistinct(facts, "a fact is listed twice");
        return new TrustedIssuer(issuer, facts.ToFrozenSet());
    }

    private static IssuerDescription ReadDescription(JsonElement json)
    {
        var id = Text(json, "issuer_id");
        Require(IsIssuerId(id), "an issuer_id is not a plain HTTPS address");
        var lifetimeWeeks = Number(json, "lifetime_weeks");
        Require(lifetimeWeeks is >= 1 and <= MaxLifetimeWeeks, "lifetime_weeks is not 1 to 12");

        var certificates = Items(json, "certificates").Select(ReadCertificate).ToArray();
        Require(certificates.Length > 0, "an issuer has no certificate");
        CertificateSchedule.RequireIssuers(CertificateSchedule.ReadAll(certificates));
        return new IssuerDescription(id, (int)lifetimeWeeks, Array.AsReadOnly(certificates));
    }

    private static byte[] ReadCertificate(JsonElement json)
    {
        Require(json.ValueKind == JsonValueKind.String, "a certificate is not text");
        var text = json.GetString()!;
        var der = new byte[text.Length];
        // Encoding again exposes spaces, which the decoder skips.
        Require(Convert.TryFromBase64String(text, der, out var size) && Convert.ToBase64String(der, 0, size) == text, "a certificate is not plain base64");
        return der[..size];
    }

    private static MdocClaim ReadFact(JsonElement json)
    {
        var fact = new MdocClaim(Text(json, "doctype"), Text(json, "namespace"), Text(json, "element"));
        if (Rules.Fact.IsKeptForEuAge(fact.DocType) || Rules.Fact.IsKeptForEuAge(fact.Namespace))
            Require(fact.DocType == EuAgeType && fact.Namespace == EuAgeType && IsEuAge(fact.Element), "it has an unknown EU age fact");
        return fact;
    }

    private static WalletAttester ReadAttester(JsonElement json)
    {
        var name = Text(json, "name", allowSpaces: true);
        Require(json.TryGetProperty("jwk", out var jwk), "a wallet maker has no key");
        return new WalletAttester(name, Jwk.ToPublicKey(jwk));
    }

    /// <summary>
    /// If two did, a holder could swap one's certificate for the other's, which no signature covers, and the credential would count
    /// as either issuer's. One issuer may use a key again in a new certificate.
    /// </summary>
    internal static bool ShareKey(IEnumerable<TrustedIssuer> issuers)
    {
        var keys = issuers.SelectMany(i => i.Issuer.Certificates.Select(c => Convert.ToHexString(Crypto.Certificates.Read(c).PublicKey)).Distinct()).ToArray();
        return keys.Distinct().Count() != keys.Length;
    }

    /// <summary>Section 6, with no path. Only the usual spelling, so that one issuer cannot appear under two names.</summary>
    internal static bool IsIssuerId(string id) =>
        id.Length <= MaxTextLength && Uri.TryCreate(id, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0
        && id.All(char.IsAscii) && !uri.Host.EndsWith('.') && id == uri.GetLeftPart(UriPartial.Authority);

    /// <summary>age_over_01 to age_over_99.</summary>
    private static bool IsEuAge(string element) =>
        element.StartsWith("age_over_", StringComparison.Ordinal) && element["age_over_".Length..] is [>= '0' and <= '9', >= '0' and <= '9'] and not "00";

    private static string Text(JsonElement parent, string name, bool allowSpaces = false)
    {
        var text = StrictJson.Text(parent, name);
        Require(!string.IsNullOrWhiteSpace(text) && text.Length <= MaxTextLength
            && !text.Any(c => char.IsControl(c) || (!allowSpaces && char.IsWhiteSpace(c))), $"{name} is missing or not allowed");
        return text!;
    }

    private static long Number(JsonElement parent, string name)
    {
        var number = 0L;
        Require(parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out number), $"{name} is missing or not a whole number");
        return number;
    }

    private static DateTimeOffset Time(JsonElement parent, string name)
    {
        var seconds = Number(parent, name);
        Require(seconds >= 0 && seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds(), $"{name} is out of range");
        return DateTimeOffset.FromUnixTimeSeconds(seconds);
    }

    private static JsonElement.ArrayEnumerator Items(JsonElement parent, string name)
    {
        JsonElement list = default;
        Require(parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out list) && list.ValueKind == JsonValueKind.Array, $"{name} is missing or not a list");
        return list.EnumerateArray();
    }

    private static void RequireDistinct<T>(IEnumerable<T> items, string problem)
    {
        var seen = new HashSet<T>();
        Require(items.All(seen.Add), problem);
    }

    private static void Require(bool condition, string problem)
    {
        if (!condition) throw new MalformedTrustListException($"{Refused}{problem}.");
    }
}
