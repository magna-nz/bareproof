using System.Buffers;
using Bareproof.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace Bareproof.AspNetCore;

/// <summary>Between ASP.NET Core and the libraries. Compiled into both hosting packages.</summary>
internal static class HttpReplies
{
    private static readonly ProtocolReply TooLarge = new(StatusCodes.Status413PayloadTooLarge, "application/json", """{"error":"invalid_request"}""");

    /// <summary>Joined if sent more than once, because Multipaz may do that.</summary>
    public static string? ContentType(HttpRequest request) => request.Headers.ContentType is { Count: > 0 } values ? string.Join(",", values.ToArray()) : null;

    public static IReadOnlyList<string> Header(HttpRequest request, string name) => [.. request.Headers[name].Select(v => v ?? "")];

    /// <summary>Reads the body, and handles it only if it is not too large.</summary>
    public static async Task HandleAsync(HttpContext context, int maxBytes, Func<HttpRequest, ReadOnlyMemory<byte>, CancellationToken, Task<ProtocolReply>> handle)
    {
        var reply = await ReadAsync(context.Request, maxBytes, context.RequestAborted) is { } body ? await handle(context.Request, body, context.RequestAborted) : TooLarge;
        await SendAsync(context.Response, reply);
    }

    public static async Task SendAsync(HttpResponse response, ProtocolReply reply)
    {
        response.StatusCode = reply.Status;
        response.ContentType = reply.ContentType;
        response.Headers.CacheControl = "no-store";
        response.Headers.XContentTypeOptions = "nosniff";
        if (reply.Status == StatusCodes.Status401Unauthorized) response.Headers[HeaderNames.WWWAuthenticate] = new StringValues("DPoP algs=\"ML-DSA-65\"");
        await response.WriteAsync(reply.Body, response.HttpContext.RequestAborted);
    }

    /// <summary>Null if it is too large. Never keeps more than the limit.</summary>
    private static async Task<byte[]?> ReadAsync(HttpRequest request, int maxBytes, CancellationToken ct)
    {
        if (request.ContentLength > maxBytes) return null;
        while (true)
        {
            var read = await request.BodyReader.ReadAsync(ct);
            var isTooLarge = read.Buffer.Length > maxBytes;
            var body = read.IsCompleted && !isTooLarge ? read.Buffer.ToArray() : null;
            request.BodyReader.AdvanceTo(isTooLarge || body is not null ? read.Buffer.End : read.Buffer.Start, read.Buffer.End);
            if (isTooLarge || body is not null) return body;
        }
    }
}
