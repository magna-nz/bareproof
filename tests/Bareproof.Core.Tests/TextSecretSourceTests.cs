using Bareproof.Core.Keys;
using Xunit;

namespace Bareproof.Core.Tests;

public class TextSecretSourceTests
{
    [Theory]
    [InlineData("AQ==")]
    [InlineData("  AQ==\n")]
    public async Task One_version(string text) => Assert.Equal([1], Assert.Single(await new TextSecretSource(_ => text).GetAsync("x")));

    [Theory]
    [InlineData("AQ== Ag== Aw==")]
    [InlineData("AQ==,Ag==,Aw==")]
    [InlineData("AQ==\r\nAg==\n\n\tAw==, ")]
    public async Task Versions_keep_their_order(string text) => Assert.Equal<byte[]>([[1], [2], [3]], await new TextSecretSource(_ => text).GetAsync("x"));

    [Theory]
    [InlineData(null, "no secret named 'x'")]
    [InlineData("", "no secret named 'x'")]
    [InlineData(" ,\n", "no secret named 'x'")]
    [InlineData("AQ== PRIVATE!", "not base64")]
    [InlineData("AQ", "not base64")]
    [InlineData("AQ==;Ag==", "not base64")]
    public async Task Bad_text_is_refused_without_quoting_it(string? text, string message)
    {
        var e = await Assert.ThrowsAsync<SecretUnavailableException>(async () => await new TextSecretSource(_ => text).GetAsync("x"));
        Assert.Contains(message, e.Message);
        Assert.DoesNotContain("PRIVATE", e.ToString());
        Assert.Null(e.InnerException);
    }

    [Fact]
    public async Task At_most_20_versions()
    {
        string Many(int count) => string.Join(' ', Enumerable.Repeat("AQ==", count));
        Assert.Equal(20, (await new TextSecretSource(_ => Many(20)).GetAsync("x")).Count);
        await Assert.ThrowsAsync<SecretUnavailableException>(async () => await new TextSecretSource(_ => Many(21)).GetAsync("x"));
    }

    [Fact]
    public async Task It_is_read_again_every_time_by_name()
    {
        var values = new Dictionary<string, string?> { ["a"] = "AQ==" };
        var source = new TextSecretSource(values.GetValueOrDefault);
        Assert.Equal([1], (await source.GetAsync("a"))[0]);
        values["a"] = "Ag== AQ==";
        Assert.Equal(2, (await source.GetAsync("a")).Count);
        await Assert.ThrowsAsync<SecretUnavailableException>(async () => await source.GetAsync("b"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await source.GetAsync(""));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await source.GetAsync("a", new CancellationToken(true)));
        Assert.Throws<ArgumentNullException>(() => new TextSecretSource(null!));
    }

    [Fact]
    public async Task Only_a_missing_secret_counts_as_deleted()
    {
        async Task<bool> IsMissing(string? text) =>
            (await Assert.ThrowsAsync<SecretUnavailableException>(async () => await new TextSecretSource(_ => text).GetAsync("x"))).IsMissing;
        Assert.True(await IsMissing(null));
        Assert.True(await IsMissing(" "));
        Assert.False(await IsMissing("not base64!"));
    }
}
