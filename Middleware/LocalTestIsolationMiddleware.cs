using System.Text.Json;
using CentralAuthApi.Service;
using Microsoft.Extensions.Options;
using CentralAuthApi.Models;

namespace CentralAuthApi.Middleware
{
    /// <summary>
    /// Requests carrying a local-test access token NEVER reach the controllers (and so never
    /// the live database or external services). They are answered from the isolated fixture file
    /// (LocalTest/testdata.json, keys like "GET /auth/pending-users"), or refused.
    /// Tokens with the local_test claim are rejected outright unless the gate is open.
    /// </summary>
    public class LocalTestIsolationMiddleware
    {
        private static readonly string[] PassThrough = { "/auth/refresh", "/auth/logout", "/auth/health", "/health" };
        private readonly RequestDelegate _next;
        private readonly IWebHostEnvironment _env;
        private readonly LocalTestAuthSettings _s;
        private Dictionary<string, JsonElement>? _data;

        public LocalTestIsolationMiddleware(RequestDelegate next, IWebHostEnvironment env, IOptions<LocalTestAuthSettings> s)
        { _next = next; _env = env; _s = s.Value; }

        public async Task InvokeAsync(HttpContext ctx, LocalTestAuthService svc)
        {
            if (ctx.User.FindFirst(LocalTestAuthService.ClaimName)?.Value != "true")
            { await _next(ctx); return; }

            if (!svc.IsActive(ctx))
            {
                ctx.Response.StatusCode = 401;
                await ctx.Response.WriteAsJsonAsync(new { error = "Invalid session.", code = "SESSION_INVALID" });
                return;
            }

            var path = ctx.Request.Path.Value!.TrimEnd('/').ToLowerInvariant();
            if (PassThrough.Contains(path)) { await _next(ctx); return; }

            var key = $"{ctx.Request.Method.ToUpperInvariant()} {path}";
            var data = Load();
            if (Match(data, key) is { } hit)
            {
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync(hit.GetRawText());
                return;
            }

            var isRead = HttpMethods.IsGet(ctx.Request.Method);
            ctx.Response.StatusCode = isRead ? 404 : 403;
            await ctx.Response.WriteAsJsonAsync(new
            {
                error = isRead
                    ? $"No local test data defined for '{key}'. Add it to {_s.TestDataFile}."
                    : "The local test account is read-only and isolated from live data.",
                code = "LOCAL_TEST_ISOLATED"
            });
        }

        // exact match first, then patterns where a "*" segment matches any single segment
        private static JsonElement? Match(Dictionary<string, JsonElement> data, string key)
        {
            if (data.TryGetValue(key, out var exact)) return exact;
            var ks = key.Split('/');
            foreach (var (pattern, value) in data)
            {
                var ps = pattern.Split('/');
                if (ps.Length == ks.Length && ps.Zip(ks).All(p => p.First == "*" || p.First == p.Second)) return value;
            }
            return null;
        }

        private static string Normalize(string key)
        {
            var i = key.IndexOf(' ');
            return i < 0 ? key.ToLowerInvariant() : key[..i].ToUpperInvariant() + " " + key[(i + 1)..].Trim().TrimEnd('/').ToLowerInvariant();
        }

        private Dictionary<string, JsonElement> Load()
        {
            if (_data != null) return _data;
            var file = Path.Combine(_env.ContentRootPath, _s.TestDataFile);
            var raw = File.Exists(file)
                ? JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(file))!
                : new();
            return _data = raw.ToDictionary(k => Normalize(k.Key), k => k.Value);
        }
    }
}
