using Bareproof.Core;

namespace Bareproof.Verifier.OpenId;

public sealed record OpenIdVerifierOptions
{
    /// <summary>The site's host. Must match the certificate and <see cref="ResponseUriBase"/>.</summary>
    public required string Host { get; init; }
    /// <summary>The answer ID is added as the last path segment.</summary>
    public required string ResponseUriBase { get; init; }
    /// <summary>The request ID is added as the last path segment.</summary>
    public required string RequestUriBase { get; init; }
    /// <summary>Where the browser returns after a same-device proof.</summary>
    public required string ReturnUri { get; init; }
    /// <summary>30 seconds to 15 minutes.</summary>
    public TimeSpan RequestLifetime { get; init; } = TimeSpan.FromMinutes(2);
    public bool EncryptAnswers { get; init; } = true;
}

/// <summary>A fact that was proved, and who stated it.</summary>
public sealed record ProvedFact(MdocClaim Claim, string IssuerId);

public enum ProofFlow
{
    /// <summary>The visitor opens a link on the device they are using.</summary>
    SameDevice,
    /// <summary>The visitor scans a code with a phone. Someone could show that code to another person.</summary>
    OtherDevice,
}

/// <summary>Why a proof was refused. <c>ReusedDeviceKey</c> means that two facts in one answer had the same key. A credential used in an earlier answer is not detected.
/// <c>Declined</c> does not show that the user said no, because anyone who sees the QR code can send it.</summary>
public enum ProofFailure
{
    None, NotAnswered, Declined, Malformed, ProfileViolation, WrongClaim, ReusedDeviceKey, TrustUnavailable, UntrustedIssuer,
    InvalidIssuerSignature, NotValidNow, InvalidDeviceSignature,
}

/// <param name="Failure">Log it, but show users one general message.</param>
/// <param name="RelayProtected">False for a proof made on another device.</param>
public sealed record ProofResult(ProofFailure Failure, IReadOnlyList<ProvedFact> Facts, bool RelayProtected)
{
    public bool IsValid => Failure == ProofFailure.None;
}

/// <param name="Link">Show it as a button on the same device, or as a QR code for another one.</param>
public sealed record ProofRequest(string Link);
