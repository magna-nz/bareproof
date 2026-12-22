using System.Text.Json;
using Bareproof.Core.Rules;
using static Bareproof.Core.Tests.Rules.RuleTesting;

namespace Bareproof.Core.Tests.Rules;

public class UserAttributesTests
{
    [Fact]
    public void Shows_names_but_never_values()
    {
        var attributes = new UserAttributes().Set("city", "Wellington").Set("points", 987654).Set("birth_date", Date("1999-03-04")).Set("banned", true);
        Assert.Equal("UserAttributes(banned, birth_date, city, points)", attributes.ToString());
        Assert.Equal("UserAttributes()", new UserAttributes().ToString());
        Assert.Equal("{}", JsonSerializer.Serialize(attributes)); // Loggers often serialize objects.
    }

    [Fact]
    public void One_users_values_never_reach_another_through_a_shared_start()
    {
        var shared = new UserAttributes().Set("country", "NZ");
        var member = shared.Set("member", true);
        var other = shared.Set("member", false);
        Assert.Equal(Truth.True, Rule.IsTrue("member").Now3Weeks(member));
        Assert.Equal(Truth.False, Rule.IsTrue("member").Now3Weeks(other));
        Assert.Equal(Truth.Unknown, Rule.IsTrue("member").Now3Weeks(shared));
        Assert.Equal(Truth.True, Rule.Equal("country", "NZ").Now3Weeks(member));
    }

    [Fact]
    public void A_name_can_be_set_only_once()
    {
        var attributes = new UserAttributes().Set("vip", true);
        Assert.Throws<ArgumentException>(() => attributes.Set("vip", false));
        Assert.Throws<ArgumentException>(() => attributes.Set("vip", true));
        Assert.Throws<ArgumentException>(() => attributes.Set("vip", 1));
        Assert.Throws<ArgumentException>(() => attributes.Set("vip", "secret-value"));
        Assert.Throws<ArgumentException>(() => attributes.Set("vip", Date("2020-01-01")));
    }

    [Fact]
    public void Refuses_names_a_rule_could_not_use_and_null()
    {
        foreach (var name in LimitTests.BadNames)
        {
            Assert.Throws<ArgumentException>(() => new UserAttributes().Set(name, "x"));
            Assert.Throws<ArgumentException>(() => new UserAttributes().Set(name, 1));
            Assert.Throws<ArgumentException>(() => new UserAttributes().Set(name, true));
            Assert.Throws<ArgumentException>(() => new UserAttributes().Set(name, Date("2020-01-01")));
        }
        Assert.Throws<ArgumentNullException>(() => new UserAttributes().Set(null!, 1));
        Assert.Throws<ArgumentNullException>(() => new UserAttributes().Set("city", (string)null!));
        _ = new UserAttributes().Set("a", 1).Set(new string('z', 64), 1).Set("0_9", 1);
    }

    [Fact]
    public void No_error_shows_a_value()
    {
        const string secret = "Secret Value";
        var attributes = new UserAttributes().Set("city", secret);
        Exception[] errors =
        [
            Assert.Throws<ArgumentException>(() => attributes.Set("city", secret)),
            Assert.Throws<ArgumentException>(() => attributes.Set(secret, "city")), // Swapped by mistake.
            Assert.Throws<ArgumentException>(() => Rule.Equal("city", "x").Evaluate(attributes, Now, Now)),
        ];
        Assert.All(errors, e => Assert.DoesNotContain(secret, e.ToString()));
    }
}
