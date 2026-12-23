using Bareproof.AspNetCore;
using Bareproof.Core;
using Bareproof.Core.Trust;

namespace Bareproof.Verifier.AspNetCore;

/// <summary>Trusts the issuers whose texts are in the settings. Read again on every use, but parsed only if one changed.</summary>
internal sealed class SettingsTrust : ITrustSource
{
    private sealed record Loaded(string?[] Texts, TrustSnapshot Trust);

    private readonly Settings _settings;
    private readonly SiteSetup _setup;
    private readonly LocalIssuer? _localIssuer;
    private readonly string[] _names;
    private volatile Loaded? _loaded;

    /// <exception cref="InvalidOperationException">A text is missing or wrong.</exception>
    public SettingsTrust(Settings settings, SiteSetup setup, LocalIssuer? localIssuer)
    {
        (_settings, _setup, _localIssuer, _names) = (settings, setup, setup.IsDevelopment ? localIssuer : null, [.. setup.Trusted.Keys]);
        try
        {
            _loaded = Load(ReadTexts());
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            throw new InvalidOperationException(e.Message, e);
        }
    }

    public async ValueTask<TrustSnapshot> GetAsync(CancellationToken ct = default)
    {
        var loaded = _loaded;
        try
        {
            var texts = ReadTexts();
            if (loaded is null || !loaded.Texts.SequenceEqual(texts)) _loaded = loaded = Load(texts);
        }
        catch (Exception e) when (e is FormatException or ArgumentException or InvalidOperationException)
        {
            throw new TrustUnavailableException(e.Message, e);
        }

        var local = _names.Where((_, i) => loaded.Texts[i] is null).SelectMany(name => _setup.Trusted[name]).ToHashSet();
        if (local.Count == 0) return loaded.Trust;
        return new TrustSnapshot([.. loaded.Trust.Issuers, new TrustedIssuer(await _localIssuer!.DescribeAsync(ct), local)], []);
    }

    /// <summary>Null for one that is not set, which is allowed only if there is an issuer in this app to use instead.</summary>
    private string?[] ReadTexts() => [.. _names.Select(name => _settings[$"Issuers:{name}"] ?? (_localIssuer is not null ? null
        : throw new InvalidOperationException($"Bareproof:Site:Issuers:{name} is not set. The issuer gives you this text, from IssuerDescription.ToText.")))];

    private Loaded Load(string?[] texts)
    {
        var issuers = new List<TrustedIssuer>();
        foreach (var (name, text) in _names.Zip(texts))
        {
            if (text is null) continue;
            try
            {
                issuers.Add(new TrustedIssuer(IssuerDescription.Parse(text), _setup.Trusted[name]));
            }
            catch (FormatException e)
            {
                throw new FormatException($"Bareproof:Site:Issuers:{name} cannot be used. {e.Message}", e);
            }
        }
        if (TrustList.ShareKey(issuers)) throw new FormatException("Two of the issuers in Bareproof:Site:Issuers share a key.");
        return new Loaded(texts, new TrustSnapshot(issuers.AsReadOnly(), []));
    }
}
