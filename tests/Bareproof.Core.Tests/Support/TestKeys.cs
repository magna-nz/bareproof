using Bareproof.Core.Crypto;

namespace Bareproof.Core.Tests.Support;

internal static class TestKeys
{
    /// <summary>A Tuesday.</summary>
    public static readonly DateTimeOffset Now = new(2026, 12, 22, 10, 30, 0, TimeSpan.Zero);

    public static readonly byte[] IssuerSeed = Seed(1);
    public static readonly byte[] DeviceSeed = Seed(2);
    public static readonly byte[] SiteSeed = Seed(3);
    public static readonly SoftwareSigningKey Issuer = new(IssuerSeed);
    public static readonly SoftwareSigningKey Device = new(DeviceSeed);
    public static readonly SoftwareSigningKey Site = new(SiteSeed);

    public static readonly DateTimeOffset NotBefore = new(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset NotAfter = NotBefore.AddYears(1);
    public static readonly byte[] IssuerCertificate = Certificates.CreateIssuerAsync(Issuer, "Test issuer", NotBefore, NotAfter).Result;
    public static readonly CertifiedKey CertifiedIssuer = new(Issuer, IssuerCertificate);

    public static byte[] Seed(byte value) => [.. Enumerable.Repeat(value, 32)];

    public static byte[] Vector(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", name));

    /// <summary>Changes one bit.</summary>
    public static byte[] Flip(byte[] data, int index, int bit = 0)
    {
        byte[] changed = [.. data];
        changed[index] ^= (byte)(1 << bit);
        return changed;
    }
}

/// <summary>Remembers what it was asked to sign.</summary>
internal sealed class RecordingKey(ISigningKey inner) : ISigningKey
{
    public byte[]? Message { get; private set; }
    public byte[] PublicKey => inner.PublicKey;
    public Task<byte[]> SignAsync(byte[] message, CancellationToken ct = default)
    {
        Message = message;
        return inner.SignAsync(message, ct);
    }
}

internal sealed class TestClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}
