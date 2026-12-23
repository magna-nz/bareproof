using Bareproof.Core.Crypto;
using Bareproof.Core.Mdoc;

namespace Bareproof.Core.Keys;

/// <summary>A new signing key and its certificate, as text for your settings. Make one on a trusted computer: <c>Console.WriteLine(await NewKey.ForSiteAsync("shop.example"))</c>.</summary>
/// <remarks>For a key in a key service, use <see cref="Certificates"/> instead.</remarks>
public sealed class NewKey
{
    /// <summary>Servers and wallets need time to see a replacement before it starts.</summary>
    private static readonly TimeSpan Notice = TimeSpan.FromDays(2);

    private NewKey(string key, string certificate, DateTimeOffset startsOn) => (Key, Certificate, StartsOn) = (key, certificate, startsOn);

    /// <summary>Secret. Put it in your secret store, and never in source control or a log.</summary>
    public string Key { get; }

    /// <summary>Public. It lasts a year, but an issuer must replace it before the credentials it signs would outlast it: 3 weeks early by default.</summary>
    public string Certificate { get; }

    /// <summary>Always a Monday, 00:00 UTC.</summary>
    public DateTimeOffset StartsOn { get; }

    /// <param name="name">The organisation's name, 1 to 64 characters.</param>
    /// <param name="isReplacement">False for a first key, which works at once. True to start on a later Monday, at least 2 days away. Then put its texts beside the old ones, separated by a space.</param>
    public static Task<NewKey> ForIssuerAsync(string name, bool isReplacement = false, TimeProvider? clock = null) =>
        CreateAsync((key, start) => Certificates.CreateIssuerAsync(key, name, start, start.AddYears(1)), isReplacement, clock);

    /// <param name="host">The site's host, such as <c>shop.example</c>.</param>
    /// <param name="isReplacement">As for <see cref="ForIssuerAsync"/>.</param>
    public static Task<NewKey> ForSiteAsync(string host, bool isReplacement = false, TimeProvider? clock = null) =>
        CreateAsync((key, start) => Certificates.CreateSiteAsync(key, host, start, start.AddYears(1)), isReplacement, clock);

    private static async Task<NewKey> CreateAsync(Func<ISigningKey, DateTimeOffset, Task<byte[]>> certify, bool isReplacement, TimeProvider? clock)
    {
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        var start = ValidityPeriod.For(now, lifetimeWeeks: 1).ValidFrom;
        while (isReplacement && start - now < Notice) start = start.AddDays(7);
        var seed = MlDsa.GenerateSeed();
        return new NewKey(Convert.ToBase64String(seed), Convert.ToBase64String(await certify(new SoftwareSigningKey(seed), start).ConfigureAwait(false)), start);
    }

    /// <summary>Contains the secret key.</summary>
    public override string ToString() => $"Key (SECRET):\n{Key}\n\nCertificate (public, starts {StartsOn:yyyy-MM-dd}):\n{Certificate}\n";
}
