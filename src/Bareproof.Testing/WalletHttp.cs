using System.Net;
using System.Text.Json;
using Bareproof.Core;
using Bareproof.Core.Jose;

namespace Bareproof.Testing;

/// <summary>HTTPS only, with no redirects and limited sizes.</summary>
internal sealed class WalletHttp
{
    private const int MaxReplyBytes = 1024 * 1024;

    /// <summary>In whole MiB, at least 2. A credential may be 64 KiB, which is under 88 KiB as base64 in JSON.</summary>
    public static int MaxCredentialReplyBytes(int count) => Math.Max(2, ((count * 88) + 1023) / 1024) * 1024 * 1024;

    private readonly HttpClient _client;

    public WalletHttp(HttpMessageHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        if (handler is HttpClientHandler { AllowAutoRedirect: true } or SocketsHttpHandler { AllowAutoRedirect: true })
            throw new ArgumentException("Set AllowAutoRedirect to false. A wallet must not follow redirects.", nameof(handler));
        _client = new HttpClient(handler, disposeHandler: false);
    }

    public async Task<JsonElement> GetJsonAsync(string url, CancellationToken ct) =>
        ParseJson(url, await SendAsync(new HttpRequestMessage(HttpMethod.Get, url), HttpText.Json, ct).ConfigureAwait(false));

    public async Task<string> GetTextAsync(string url, string contentType, CancellationToken ct) =>
        System.Text.Encoding.UTF8.GetString(await SendAsync(new HttpRequestMessage(HttpMethod.Get, url), contentType, ct).ConfigureAwait(false));

    public async Task<JsonElement> PostAsync(string url, HttpContent? content, IReadOnlyDictionary<string, string> headers, CancellationToken ct, int maxBytes = MaxReplyBytes)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        foreach (var (name, value) in headers) request.Headers.TryAddWithoutValidation(name, value);
        return ParseJson(url, await SendAsync(request, HttpText.Json, ct, maxBytes).ConfigureAwait(false), maxBytes);
    }

    public static bool IsHttps(string? url, out Uri uri) =>
        Uri.TryCreate(url, UriKind.Absolute, out uri!) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0 && !url!.Contains('#');

    private async Task<byte[]> SendAsync(HttpRequestMessage request, string contentType, CancellationToken ct, int maxBytes = MaxReplyBytes)
    {
        var url = request.RequestUri!;
        Json.Require(url.Scheme == Uri.UriSchemeHttps, $"{url} is not HTTPS.");
        using (request)
        using (var reply = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
        {
            Json.Require(reply.RequestMessage?.RequestUri is not { } final || final == url, $"{url} redirected, and the handler followed it.");
            var body = await ReadAsync(reply.Content, url, maxBytes, ct).ConfigureAwait(false);
            if (reply.StatusCode != HttpStatusCode.OK) throw Json.Refuse($"{url} replied {(int)reply.StatusCode}{ErrorCode(body, maxBytes)}.");
            Json.Require(HttpText.IsType(reply.Content.Headers.ContentType?.ToString(), contentType), $"{url} must reply with content type {contentType}.");
            return body;
        }
    }

    private static async Task<byte[]> ReadAsync(HttpContent content, Uri url, int maxBytes, CancellationToken ct)
    {
        using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var result = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (await stream.ReadAsync(buffer, ct).ConfigureAwait(false) is > 0 and var count)
        {
            Json.Require(result.Length + count <= maxBytes, $"{url} sent more than {maxBytes / (1024 * 1024)} MiB.");
            result.Write(buffer, 0, count);
        }
        return result.ToArray();
    }

    /// <summary>Only a short standard code, because the rest of the body could hold anything.</summary>
    private static string ErrorCode(byte[] body, int maxBytes)
    {
        try
        {
            return StrictJson.Text(StrictJson.ParseObject(body, maxBytes), "error") is { Length: <= 64 } error
                && error.All(c => char.IsAsciiLetterLower(c) || c == '_') ? $" with '{error}'" : "";
        }
        catch (MalformedJoseException)
        {
            return "";
        }
    }

    private static JsonElement ParseJson(string url, byte[] body, int maxBytes = MaxReplyBytes)
    {
        try
        {
            return StrictJson.ParseObject(body, maxBytes);
        }
        catch (MalformedJoseException e)
        {
            throw Json.Refuse($"{url} did not send a valid JSON object. {e.Message}");
        }
    }
}
