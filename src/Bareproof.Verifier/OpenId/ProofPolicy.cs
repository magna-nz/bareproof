using System.Text.Json;
using System.Text.Json.Nodes;
using Bareproof.Core;
using Bareproof.Core.Jose;

namespace Bareproof.Verifier.OpenId;

/// <summary>What a page needs: every fact of at least one group. Two policies are equal if they ask for the same groups, in any order.</summary>
/// <remarks>Several facts do not prove one person. Two people could combine theirs. See section 9.</remarks>
public sealed class ProofPolicy : IEquatable<ProofPolicy>
{
    private const int MaxGroups = 4;
    private const int MaxClaims = 8;

    private readonly string _canonical;

    private ProofPolicy(MdocClaim[][] groups)
    {
        if (groups.Length is < 1 or > MaxGroups) throw new ArgumentException($"Give 1 to {MaxGroups} options.");
        if (groups.Any(g => g.Length == 0)) throw new ArgumentException("Give at least one claim.");
        if (groups.Sum(g => g.Length) > MaxClaims) throw new ArgumentException($"A policy has at most {MaxClaims} claims.");
        if (groups.Any(g => g.Distinct().Count() != g.Length)) throw new ArgumentException("A claim is repeated.");

        var sorted = groups.Select(Canonical).Order(StringComparer.Ordinal).ToArray();
        if (sorted.Distinct().Count() != sorted.Length) throw new ArgumentException("An option is repeated.");
        _canonical = $"[{string.Join(',', sorted)}]";
        Groups = Array.AsReadOnly([.. groups.Select(g => (IReadOnlyList<MdocClaim>)Array.AsReadOnly(g))]);
    }

    public IReadOnlyList<IReadOnlyList<MdocClaim>> Groups { get; }

    public static ProofPolicy Require(MdocClaim claim) => AllOf(claim);

    /// <summary>Every one of these facts, 1 to 8.</summary>
    public static ProofPolicy AllOf(params MdocClaim[] claims)
    {
        ArgumentNullException.ThrowIfNull(claims);
        foreach (var claim in claims) RequireComplete(claim);
        return new([[.. claims]]);
    }

    /// <summary>Any one of up to 4 options, with at most 8 facts in total. The site learns which option was used.</summary>
    public static ProofPolicy AnyOf(params ProofPolicy[] options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Contains(null!)) throw new ArgumentException("An option is null.", nameof(options));
        return new([.. options.SelectMany(o => o.Groups).Select(g => g.ToArray())]);
    }

    public bool Equals(ProofPolicy? other) => other is not null && other._canonical == _canonical;
    public override bool Equals(object? obj) => Equals(obj as ProofPolicy);
    public override int GetHashCode() => _canonical.GetHashCode(StringComparison.Ordinal);

    internal JsonArray ToJson() => new([.. Groups.Select(g => new JsonArray([.. g.Select(ToJson)]))]);

    internal static ProofPolicy FromJson(JsonElement json) => new([.. json.EnumerateArray().Select(g => g.EnumerateArray().Select(ReadClaim).ToArray())]);

    internal static JsonNode ToJson(MdocClaim claim) => new JsonArray(claim.DocType, claim.Namespace, claim.Element);

    internal static MdocClaim ReadClaim(JsonElement json) => new(json[0].GetString()!, json[1].GetString()!, json[2].GetString()!);

    private static string Canonical(MdocClaim[] group) => $"[{string.Join(',', group.Select(c => ToJson(c).ToJsonString()).Order(StringComparer.Ordinal))}]";

    private static void RequireComplete(MdocClaim claim)
    {
        if (claim is null || string.IsNullOrEmpty(claim.DocType) || string.IsNullOrEmpty(claim.Namespace) || string.IsNullOrEmpty(claim.Element))
            throw new ArgumentException("A claim is null or has an empty part.", nameof(claim));
    }
}
