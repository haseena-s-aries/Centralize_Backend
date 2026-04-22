using System.Diagnostics;

namespace CentralAuthApi.Middleware
{
    public class PerformanceMonitorMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<PerformanceMonitorMiddleware> _logger;

        // ✅ thresholds — adjust these to your needs
        private const long SlowRequestMs = 1000;  // warn if > 1 second
        private const long VerySlowMs = 3000;  // error if > 3 seconds

        public PerformanceMonitorMiddleware(
            RequestDelegate next,
            ILogger<PerformanceMonitorMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            // ✅ skip swagger and static files — no need to monitor these
            var path = context.Request.Path.Value ?? "";
            if (path.StartsWith("/swagger") ||
                path.StartsWith("/favicon"))
            {
                await _next(context);
                return;
            }

            var stopwatch = Stopwatch.StartNew();
            var method = context.Request.Method;
            var startTime = DateTime.UtcNow;

            try
            {
                await _next(context);
            }
            finally
            {
                stopwatch.Stop();
                var elapsed = stopwatch.ElapsedMilliseconds;
                var statusCode = context.Response.StatusCode;

                // ✅ choose log level based on how slow the request was
                if (elapsed >= VerySlowMs)
                {
                    _logger.LogError(
                        "VERY SLOW REQUEST: {Method} {Path} responded {StatusCode} in {Elapsed}ms — investigate immediately!",
                        method, path, statusCode, elapsed);
                }
                else if (elapsed >= SlowRequestMs)
                {
                    _logger.LogWarning(
                        "SLOW REQUEST: {Method} {Path} responded {StatusCode} in {Elapsed}ms",
                        method, path, statusCode, elapsed);
                }
                else
                {
                    _logger.LogInformation(
                        "REQUEST: {Method} {Path} responded {StatusCode} in {Elapsed}ms",
                        method, path, statusCode, elapsed);
                }

                // ✅ log extra detail for errors
                if (statusCode >= 500)
                {
                    _logger.LogError(
                        "SERVER ERROR: {Method} {Path} returned {StatusCode} at {StartTime}",
                        method, path, statusCode, startTime);
                }
                else if (statusCode >= 400)
                {
                    _logger.LogWarning(
                        "CLIENT ERROR: {Method} {Path} returned {StatusCode}",
                        method, path, statusCode);
                }
            }
        }
    }
}