using System.Text.Json;
using Bareproof.Core.Mdoc;
using static Bareproof.Core.Tests.Support.TestKeys;

namespace Bareproof.Core.Tests;

public class SessionTranscriptTests
{
    private static readonly JsonElement Published = JsonDocument.Parse(Vector("openid4vp-handover.json")).RootElement;
    private static readonly string Nonce = Published.GetProperty("nonce").GetString()!;
    private static readonly byte[] Thumbprint = Convert.FromHexString(Published.GetProperty("jwkThumbprintHex").GetString()!);

    [Fact]
    public void Redirect_matches_the_published_example()
    {
        var example = Published.GetProperty("redirect");
        var actual = SessionTranscript.ForRedirect(
            example.GetProperty("clientId").GetString()!, Nonce, Thumbprint, example.GetProperty("responseUri").GetString()!);
        Assert.Equal(example.GetProperty("sessionTranscriptHex").GetString(), Convert.ToHexStringLower(actual));
    }

    [Fact]
    public void Browser_api_matches_the_published_example()
    {
        var example = Published.GetProperty("digitalCredentialsApi");
        var actual = SessionTranscript.ForBrowserApi(example.GetProperty("origin").GetString()!, Nonce, Thumbprint);
        Assert.Equal(example.GetProperty("sessionTranscriptHex").GetString(), Convert.ToHexStringLower(actual));
    }

    // The published examples both have a thumbprint. This is the form we use: null, written out by hand.
    [Fact]
    public void Without_a_thumbprint_the_third_entry_is_null()
    {
        byte[] redirect = [0x84, 0x61, (byte)'c', 0x61, (byte)'n', 0xf6, 0x61, (byte)'r'];
        byte[] browser = [0x83, 0x61, (byte)'o', 0x61, (byte)'n', 0xf6];
        Assert.Equal(System.Security.Cryptography.SHA256.HashData(redirect), SessionTranscript.ForRedirect("c", "n", null, "r")[^32..]);
        Assert.Equal(System.Security.Cryptography.SHA256.HashData(browser), SessionTranscript.ForBrowserApi("o", "n", null)[^32..]);
    }

    [Fact]
    public void Every_input_changes_the_transcript()
    {
        byte[][] all =
        [
            SessionTranscript.ForRedirect("c", "n", null, "r"), SessionTranscript.ForRedirect("x", "n", null, "r"),
            SessionTranscript.ForRedirect("c", "x", null, "r"), SessionTranscript.ForRedirect("c", "n", null, "x"),
            SessionTranscript.ForRedirect("c", "n", new byte[32], "r"), SessionTranscript.ForBrowserApi("c", "n", null),
            SessionTranscript.ForBrowserApi("x", "n", null), SessionTranscript.ForBrowserApi("c", "x", null),
            SessionTranscript.ForBrowserApi("c", "n", new byte[32]),
        ];
        Assert.Equal(all.Length, all.Select(Convert.ToHexString).Distinct().Count());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Refuses_a_thumbprint_of_the_wrong_size(int size)
    {
        Assert.Throws<ArgumentException>(() => SessionTranscript.ForRedirect("c", "n", new byte[size], "r"));
        Assert.Throws<ArgumentException>(() => SessionTranscript.ForBrowserApi("o", "n", new byte[size]));
    }
}
