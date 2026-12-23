namespace Bareproof.Core.Mdoc;

public sealed class MalformedMdocException(string message) : Exception(message);

public enum ProfileViolation { UnknownField, NotOneClaim, WrongFixedValue, ValueNotTrue, DatesNotWeekly, WrongEncoding }

public sealed class ProfileViolationException(ProfileViolation reason, string field) : Exception($"{reason}: {field}")
{
    public ProfileViolation Reason { get; } = reason;
}
