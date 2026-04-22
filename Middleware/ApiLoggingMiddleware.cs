using System.Diagnostics;
using System.Text;

public class ApiLoggingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<ApiLoggingMiddleware> _logger;

    public ApiLoggingMiddleware(RequestDelegate next, ILogger<ApiLoggingMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // ✅ skip swagger — no need to log these
        var path = context.Request.Path.Value ?? "";
        if (path.StartsWith("/swagger") || path.StartsWith("/favicon"))
        {
            await _next(context);
            return;
        }

        // ── Log Request ──────────────────────────────────
        var request = context.Request;
        request.EnableBuffering();
        var requestBody = await ReadStreamAsync(request.Body);
        request.Body.Position = 0;

        _logger.LogInformation(
            "[REQUEST] {Method} {Path}{QueryString} | Body: {Body}",
            request.Method,
            request.Path,
            request.QueryString,
            requestBody
        );

        // ── Capture Response ──────────────────────────────
        var originalResponseBody = context.Response.Body;
        using var responseBuffer = new MemoryStream();
        context.Response.Body = responseBuffer;

        var stopwatch = Stopwatch.StartNew();

        try
        {
            await _next(context);
        }
        finally
        {
            // ✅ ALWAYS restore body — even if exception thrown
            stopwatch.Stop();

            // ✅ only log body if NOT compressed
            var contentEncoding = context.Response.Headers["Content-Encoding"].ToString();
            var isCompressed = contentEncoding.Contains("br") ||
                                  contentEncoding.Contains("gzip");

            responseBuffer.Position = 0;

            // ✅ only read body if not compressed — avoids garbled text
            var responseBody = isCompressed
                ? $"(compressed — {responseBuffer.Length} bytes)"
                : await ReadStreamAsync(responseBuffer);

            responseBuffer.Position = 0;
            await responseBuffer.CopyToAsync(originalResponseBody);
            context.Response.Body = originalResponseBody;

            _logger.LogInformation(
                "[RESPONSE] {StatusCode} | {Elapsed}ms | Body: {Body}",
                context.Response.StatusCode,
                stopwatch.ElapsedMilliseconds,
                responseBody
            );
        }
    }

    private static async Task<string> ReadStreamAsync(Stream stream)
    {
        if (!stream.CanRead || stream.Length == 0)
            return "(empty)";
        using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
        return await reader.ReadToEndAsync();
    }
}
