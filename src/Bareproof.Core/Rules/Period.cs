namespace Bareproof.Core.Rules;

/// <summary>From <paramref name="From"/> until just before <paramref name="Until"/>, in UTC ticks.</summary>
internal readonly record struct Period(long From, long Until)
{
    /// <summary>
    /// Whether something that becomes true, once, has done so. Places on Earth may disagree between <paramref name="first"/>
    /// and <paramref name="last"/>, so neither yes nor no is safe there.
    /// </summary>
    public Truth IsPast(long first, long last) =>
        From >= last ? Truth.True : Until <= first ? Truth.False : Truth.Unknown;
}

/// <summary>When a calendar day begins, in UTC ticks. A day is its <see cref="DateOnly.DayNumber"/>, and may be after year 9999.</summary>
internal static class Earth
{
    /// <summary>UTC+14, the first place to reach a date.</summary>
    public static long DayBeginsAnywhere(int day) => day * TimeSpan.TicksPerDay - 14 * TimeSpan.TicksPerHour;

    /// <summary>UTC-12, the last place to reach a date.</summary>
    public static long DayBeginsEverywhere(int day) => day * TimeSpan.TicksPerDay + 12 * TimeSpan.TicksPerHour;
}
