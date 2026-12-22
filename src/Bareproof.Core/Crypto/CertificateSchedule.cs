using Bareproof.Core.Mdoc;

namespace Bareproof.Core.Crypto;

/// <summary>Which of several certificates is in use this week (section 4). The same rule for issuers, sites and wallets.</summary>
internal static class CertificateSchedule
{
    /// <exception cref="FormatException">A certificate is not allowed, or two start together.</exception>
    public static CertificateInfo[] ReadAll(IReadOnlyList<byte[]> certificates)
    {
        var infos = certificates.Select(Certificates.Read).ToArray();
        // Checked over the whole list, so that a clash in the future is found now and not on that Monday.
        if (infos.DistinctBy(i => i.NotBefore).Count() != infos.Length) throw new FormatException("Two certificates start at the same time.");
        return infos;
    }

    /// <exception cref="FormatException"></exception>
    public static void RequireIssuers(IEnumerable<CertificateInfo> infos)
    {
        if (infos.Any(i => i.Host is not null)) throw new FormatException("A site's certificate cannot be used by an issuer.");
    }

    /// <summary>The latest to start by this Monday, even if its key is missing or it has ended. Null if none has started.</summary>
    public static int? CurrentIndex(CertificateInfo[] infos, DateTimeOffset now)
    {
        var weekStart = ValidityPeriod.For(now, lifetimeWeeks: 1).ValidFrom;
        int? current = null;
        for (var i = 0; i < infos.Length; i++)
            if (infos[i].NotBefore <= weekStart && (current is null || infos[i].NotBefore > infos[current.Value].NotBefore)) current = i;
        return current;
    }
}
