using System.Buffers;
using Bareproof.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace Bareproof.AspNetCore;

/// <summary>Between ASP.NET Core and the libraries. Compiled into both hosting packages.</summary>
internal static class HttpReplies
{
    /// <summary>A body is kept in memory until it is complete, so a sender may not take as long as they like.</summary>
    internal static readonly TimeSpan BodyTime = TimeSpan.FromSeconds(30);

    /// <summary>Joined if sent more than once, because Multipaz may do that.</summary>
    public static string? ContentType(HttpRequest request) => request.Headers.ContentType is { Count: > 0 } values ? string.Join(",", values.ToArray()) : null;

    public static IReadOnlyList<string> Header(HttpRequest request, string name) => [.. request.Headers[name].Select(v => v ?? "")];

    /// <summary>Reads the body, and handles it only if it is not too large or too slow.</summary>
    public static async Task HandleAsync(HttpContext context, int maxBytes, Func<HttpRequest, ReadOnlyMemory<byte>, CancellationToken, Task<ProtocolReply>> handle)
    {
        var (body, refusal) = await ReadAsync(context, maxBytes);
        await SendAsync(context.Response, body is null
            ? new ProtocolReply(refusal, "application/json", """{"error":"invalid_request"}""")
            : await handle(context.Request, body, context.RequestAborted));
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

    /// <summary>The body, or the status to refuse it with. Never keeps more than the limit, or for longer than <see cref="BodyTime"/>.</summary>
    public static async Task<(byte[]? Body, int Refusal)> ReadAsync(HttpContext context, int maxBytes)
    {
        var (request, ct) = (context.Request, context.RequestAborted);
        if (request.ContentLength > maxBytes) return (null, StatusCodes.Status413PayloadTooLarge);
        using var timer = new CancellationTokenSource(BodyTime, context.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, timer.Token);
        try
        {
            while (true)
            {
                var read = await request.BodyReader.ReadAsync(either.Token);
                var isTooLarge = read.Buffer.Length > maxBytes;
                var body = read.IsCompleted && !isTooLarge ? read.Buffer.ToArray() : null;
                request.BodyReader.AdvanceTo(isTooLarge || body is not null ? read.Buffer.End : read.Buffer.Start, read.Buffer.End);
                if (isTooLarge) return (null, StatusCodes.Status413PayloadTooLarge);
                if (body is not null) return (body, 0);
            }
        }
        catch (OperationCanceledException) when (timer.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            return (null, StatusCodes.Status408RequestTimeout);
        }
    }
}
