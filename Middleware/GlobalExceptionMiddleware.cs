using System.Text.Json;
using CentralAuthApi.Middleware;

namespace CentralAuthApi.Middleware
{
    public class GlobalExceptionMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<GlobalExceptionMiddleware> _logger;
        private readonly IHostEnvironment _env;

        public GlobalExceptionMiddleware(
            RequestDelegate next,
            ILogger<GlobalExceptionMiddleware> logger,
            IHostEnvironment env)
        {
            _next = next;
            _logger = logger;
            _env = env;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            try
            {
                await _next(context);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex,
                    "Unhandled {ExceptionType} at {Method} {Path} — {Message}",
                    ex.GetType().Name,
                    context.Request.Method,
                    context.Request.Path,
                    ex.Message);

                await HandleExceptionAsync(context, ex);
            }
        }

        private async Task HandleExceptionAsync(HttpContext context, Exception ex)
        {
            if (context.Response.HasStarted)
            {
                _logger.LogWarning("Response already started — cannot write error.");
                return;
            }

            var statusCode = ex is AppException appEx ? appEx.StatusCode : 500;
            var message = ex is AppException ? ex.Message : "An unexpected error occurred.";

            object response;

            if (_env.IsDevelopment())
            {
                response = new
                {
                    success = false,
                    statusCode,
                    message,
                    data = (object?)null,
                    detail = ex.StackTrace,
                    traceId = context.TraceIdentifier
                };
            }
            else
            {
                response = new
                {
                    success = false,
                    statusCode,
                    message,
                    data = (object?)null,
                    traceId = context.TraceIdentifier
                };
            }

            context.Response.Clear();
            context.Response.ContentType = "application/json";
            context.Response.StatusCode = statusCode;

            await context.Response.WriteAsJsonAsync(response);
        }
    }
}