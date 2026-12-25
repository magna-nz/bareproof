using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

/// <summary>
/// Compares the engine with a slow, simple model that only knows ordinary yes/no logic.
/// It looks at many moments, on calendars in different places, with both ways to place a leap day birthday,
/// and with made-up answers wherever data is missing or bad. A certain answer must be right in all of them.
/// </summary>
public class RandomRuleTests
{
    private const int Trees = 20_000;

    /// <summary>One possible world: a moment, a place, a leap day custom, and guesses for what is not known.</summary>
    private sealed record World(DateTimeOffset Moment, TimeSpan Offset, bool LeapDayInMarch, bool[] Guesses)
    {
        public DateOnly Today => DateOnly.FromDateTime(Moment.ToOffset(Offset).DateTime);
    }

    /// <summary>A rule, its plain meaning, and whether the data it reads is usable.</summary>
    private sealed record Sample(Rule Rule, Func<World, bool> Holds);

    [Fact]
    public void Never_certain_when_any_moment_disagrees()
    {
        var random = new Random(20261222);
        var answers = new int[3];
        for (var i = 0; i < Trees; i++)
        {
            var from = PickStart(random);
            var until = from + PickLength(random);
            var attributes = PickAttributes(random, from);
            var sample = Tree(random, attributes, from, until, levels: random.Next(1, 6));

            var answer = sample.Rule.Evaluate(attributes.Build(), from, until);
            answers[(int)answer]++;
            foreach (var world in Worlds(random, from, until))
            {
                var holds = sample.Holds(world);
                if ((answer == Truth.True && !holds) || (answer == Truth.False && holds))
                    Assert.Fail($"Tree {i}: {answer} but {holds} at {world.Moment:O}{world.Offset}, {from:O} to {until:O}\n{sample.Rule.Canonical()}\n{attributes}");
            }
            Assert.Equal(sample.Rule.Fingerprint(), Rule.FromJson(System.Text.Json.JsonSerializer.SerializeToElement(sample.Rule.ToJson())).Fingerprint());
        }
        Assert.All(answers, count => Assert.True(count > Trees / 10, string.Join(", ", answers))); // Not passing by always saying unknown.
    }

    /// <summary>Being careful must not go too far: for one rule, unknown is allowed only if two worlds really disagree.</summary>
    [Fact]
    public void Single_rules_are_unknown_only_when_worlds_disagree()
    {
        var random = new Random(8);
        var answers = new int[3];
        for (var i = 0; i < Trees; i++)
        {
            var from = PickStart(random);
            var until = from + PickLength(random);
            var attributes = PickAttributes(random, from);
            var sample = Leaf(random, attributes, from, until);
            var seen = Worlds(random, from, until).Select(sample.Holds).Distinct().ToArray();
            var expected = seen.Length == 2 ? Truth.Unknown : seen[0] ? Truth.True : Truth.False;
            var answer = sample.Rule.Evaluate(attributes.Build(), from, until);
            answers[(int)answer]++;
            if (expected != answer) Assert.Fail($"Rule {i}: {answer}, expected {expected}, {from:O} to {until:O}\n{sample.Rule.Canonical()}\n{attributes}");
        }
        Assert.All(answers, count => Assert.True(count > Trees / 10, string.Join(", ", answers)));
    }

    private static IEnumerable<World> Worlds(Random random, DateTimeOffset from, DateTimeOffset until)
    {
        var last = until.AddTicks(-1);
        List<DateTimeOffset> moments = [from, last];
        for (var i = 0; i < 6; i++) moments.Add(from.AddTicks(random.NextInt64(until.UtcTicks - from.UtcTicks)));
        foreach (var moment in moments)
            foreach (var hours in new[] { -12, 0, 14 })
                foreach (var march in new[] { false, true })
                    foreach (var guess in new[] { false, true }) // All guesses the same, then all mixed.
                        yield return new(moment, TimeSpan.FromHours(hours), march, moment == from || moment == last
                            ? [guess] : [.. Enumerable.Range(0, 7).Select(_ => random.Next(2) == 0)]);
    }

    private static DateTimeOffset PickStart(Random random)
    {
        // Often close to the end of February, at a whole hour, where the mistakes are.
        var day = random.Next(2) == 0 ? new DateTime(random.Next(2020, 2033), 2, 26).AddDays(random.Next(5)) : new DateTime(2020, 1, 1).AddDays(random.Next(4000));
        return new(day.AddHours(random.Next(24)).AddTicks(random.Next(-1, 2)), TimeSpan.Zero);
    }

    private static TimeSpan PickLength(Random random) => random.Next(4) switch
    {
        0 => TimeSpan.FromTicks(1),
        1 => TimeSpan.FromHours(random.Next(1, 60)),
        2 => TimeSpan.FromDays(random.Next(1, 14)),
        _ => TimeSpan.FromDays(7 * random.Next(1, 14)),
    };

    private sealed class Attributes : Dictionary<string, object>
    {
        public UserAttributes Build() => this.Aggregate(new UserAttributes(), (all, a) => a.Value switch
        {
            string s => all.Set(a.Key, s), long n => all.Set(a.Key, n), bool b => all.Set(a.Key, b), var d => all.Set(a.Key, (DateOnly)d),
        });

        public override string ToString() => string.Join(", ", this.Select(a => $"{a.Key}={a.Value}"));
    }

    private static readonly string[] Names = ["born", "ends", "city", "points", "member", "nothing"];
    private static readonly string[] Cities = ["Auckland", "Wellington", "auckland"];

    private static Attributes PickAttributes(Random random, DateTimeOffset from)
    {
        var today = DateOnly.FromDateTime(from.DateTime);
        var born = random.Next(12) switch
        {
            0 => new DateOnly(random.Next(480, 507) * 4, 2, 29) is var leap && leap > today ? new(2000, 2, 29) : leap,
            1 => today.AddDays(random.Next(-2, 5)), // Around birth, sometimes in the future.
            2 => today.AddYears(-125).AddDays(random.Next(-100, 5)),
            3 => new DateOnly(1904, 1, 1).AddDays(random.Next(-1, 2)), // A date nobody entered, and its neighbours.
            _ => today.AddYears(-random.Next(1, 100)).AddDays(random.Next(-3, 20)),
        };
        var all = new Attributes
        {
            ["born"] = born, ["ends"] = today.AddDays(random.Next(-5, 100)), ["city"] = Cities[random.Next(3)],
            ["points"] = (long)random.Next(-3, 4), ["member"] = random.Next(2) == 0,
        };
        if (random.Next(4) == 0) all.Remove(Names[random.Next(5)]);
        return all;
    }

    private static Sample Tree(Random random, Attributes attributes, DateTimeOffset from, DateTimeOffset until, int levels)
    {
        if (levels == 1 || random.Next(4) == 0) return Leaf(random, attributes, from, until);
        if (random.Next(4) == 0)
        {
            var part = Tree(random, attributes, from, until, levels - 1);
            return new(Rule.Not(part.Rule), w => !part.Holds(w));
        }
        Sample[] parts = [.. Enumerable.Range(0, random.Next(1, 4)).Select(_ => Tree(random, attributes, from, until, levels - 1))];
        while (parts.Length > 1 && CountOf(parts) > 60) parts = parts[1..];
        Rule[] rules = [.. parts.Select(p => p.Rule)];
        return random.Next(2) == 0
            ? new(Rule.All(rules), w => parts.All(p => p.Holds(w)))
            : new(Rule.Any(rules), w => parts.Any(p => p.Holds(w)));
    }

    private static int CountOf(Sample[] parts) => parts.Sum(p => p.Rule.Canonical().Split("\"rule\":").Length - 1);

    private static Sample Leaf(Random random, Attributes attributes, DateTimeOffset from, DateTimeOffset until)
    {
        var kind = random.Next(14);
        // Usually the right attribute for the rule, sometimes any other.
        var name = random.Next(10) == 0 ? Names[random.Next(6)] : kind switch { < 6 => "born", < 8 => "ends", 8 or 9 => "city", 10 or 11 => "points", 12 => "member", _ => "ends" };
        attributes.TryGetValue(name, out var stored);
        if (stored is DateOnly { Year: 1904, Month: 1, Day: 1 }) stored = null; // Nobody entered it, so it is not known.
        var guess = random.Next(7);
        Func<World, bool> When<T>(Func<T, World, bool> holds) => stored is T value ? w => holds(value, w) : w => w.Guesses[guess % w.Guesses.Length];

        var years = random.Next(1, 131);
        if (kind < 6 && stored is DateOnly b && random.Next(4) > 0) years = Math.Clamp(from.Year - b.Year, 1, 130); // The age being reached about now.
        var date = new DateOnly(2020, 1, 1).AddDays(random.Next(4000));
        if (stored is DateOnly s && random.Next(2) == 0) date = s.AddDays(random.Next(-1, 2));
        var number = random.Next(-2, 3);
        string[] cities = [.. Cities.Where(_ => random.Next(2) == 0).DefaultIfEmpty("Paris")];

        // A date of birth is usable if it is possible at every moment, somewhere on Earth.
        bool IsPossible(DateOnly born) => new World(from, TimeSpan.FromHours(14), true, []).Today >= born
            && new World(until.AddTicks(-1), TimeSpan.FromHours(-12), true, []).Today <= Birthday(born, 125, march: true);
        Func<World, bool> Age(Func<bool, bool> answer) => stored is DateOnly born && !IsPossible(born)
            ? w => w.Guesses[guess % w.Guesses.Length]
            : When<DateOnly>((d, w) => answer(w.Today >= Birthday(d, years, w.LeapDayInMarch)));

        return kind switch
        {
            < 3 => new(Rule.AgeAtLeast(name, years), Age(reached => reached)),
            < 6 => new(Rule.AgeUnder(name, years), Age(reached => !reached)),
            6 or 7 => new(Rule.StillValid(name), When<DateOnly>((d, w) => w.Today <= d)),
            8 => new(Rule.Equal(name, cities[0]), When<string>((c, _) => c == cities[0])),
            9 => new(Rule.OneOf(name, cities), When<string>((c, _) => Array.IndexOf(cities, c) >= 0)),
            10 => new(Rule.AtLeast(name, number), When<long>((n, _) => n >= number)),
            11 => new(Rule.AtMost(name, number), When<long>((n, _) => n <= number)),
            12 => new(Rule.IsTrue(name), When<bool>((m, _) => m)),
            _ => random.Next(2) == 0
                ? new(Rule.OnOrAfter(name, date), When<DateOnly>((d, _) => d >= date))
                : new(Rule.OnOrBefore(name, date), When<DateOnly>((d, _) => d <= date)),
        };
    }

    /// <summary>Written differently from the engine: walks to the day, instead of building the date.</summary>
    private static DateOnly Birthday(DateOnly born, int years, bool march)
    {
        if (born is not { Month: 2, Day: 29 }) return born.AddYears(years);
        var firstOfMarch = new DateOnly(born.Year + years, 3, 1);
        var dayBefore = firstOfMarch.AddDays(-1);
        return dayBefore.Day == 29 || !march ? dayBefore : firstOfMarch;
    }
}
