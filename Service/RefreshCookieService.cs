using CentralAuthApi.Models;
using Microsoft.Extensions.Options;

namespace CentralAuthApi.Services
{
    /// <summary>
    /// Everything transport-related about the refresh token: the HttpOnly
    /// cookie used by browsers, the body/header contract used by native apps,
    /// CSRF defence for cookie-authenticated requests, and device metadata.
    /// </summary>
    public class RefreshCookieService
    {
        public const string NativeClientHeader = "X-Client-Type";   // "native" => token in JSON body, no cookie
        public const string PlatformHeader = "X-Client-Platform";   // android | ios | web
        public const string DeviceIdHeader = "X-Device-Id";
        public const string DeviceNameHeader = "X-Device-Name";
        public const string CsrfHeader = "X-CSRF-Guard";            // must be present on cookie-authenticated POSTs

        private readonly SessionSettings _settings;
        private readonly IConfiguration _config;
        private readonly IWebHostEnvironment _env;

        public RefreshCookieService(
            IOptions<SessionSettings> settings, IConfiguration config, IWebHostEnvironment env)
        {
            _settings = settings.Value;
            _config = config;
            _env = env;
        }

        public string CookieName => _settings.CookieName;

        public bool IsNativeClient(HttpRequest request) =>
            string.Equals(request.Headers[NativeClientHeader].ToString(), "native",
                StringComparison.OrdinalIgnoreCase);

        public string? ReadCookie(HttpRequest request) =>
            request.Cookies.TryGetValue(_settings.CookieName, out var v) && !string.IsNullOrWhiteSpace(v)
                ? v : null;

        // ── Cookie ────────────────────────────────────────────────────
        public void Append(HttpContext ctx, string refreshToken, UserSession session, DateTime nowUtc)
        {
            var options = BaseOptions(ctx.Request);
            // Remember-me: persistent cookie that slides with the session.
            // Otherwise: no Expires/Max-Age => dropped when the browser session ends.
            if (session.RememberMe)
            {
                var life = session.ExpiresAtUtc - nowUtc;
                options.MaxAge = life > TimeSpan.Zero ? life : TimeSpan.Zero;
            }
            ctx.Response.Cookies.Append(_settings.CookieName, refreshToken, options);
        }

        public void Delete(HttpContext ctx) =>
            ctx.Response.Cookies.Delete(_settings.CookieName, BaseOptions(ctx.Request));

        private CookieOptions BaseOptions(HttpRequest request)
        {
            var sameSite = ParseSameSite(_settings.CookieSameSite);
            // Plain http is only tolerated for local development.
            var secure = request.IsHttps || !_env.IsDevelopment() || sameSite == SameSiteMode.None;
            return new CookieOptions
            {
                HttpOnly = true,
                Secure = secure,
                SameSite = sameSite,
                Path = _settings.CookiePath,
                Domain = string.IsNullOrWhiteSpace(_settings.CookieDomain) ? null : _settings.CookieDomain,
                IsEssential = true,
            };
        }

        private static SameSiteMode ParseSameSite(string? v) => (v ?? "Lax").Trim().ToLowerInvariant() switch
        {
            "none" => SameSiteMode.None,
            "strict" => SameSiteMode.Strict,
            _ => SameSiteMode.Lax,
        };

        // ── CSRF ──────────────────────────────────────────────────────
        // The refresh cookie is sent automatically by the browser, so
        // /auth/refresh and /auth/logout are CSRF targets. Defences, in layers:
        //   1. SameSite on the cookie.
        //   2. A custom request header — forces a CORS preflight, which only
        //      allow-listed origins pass.
        //   3. Origin must be allow-listed; Sec-Fetch-Site must not be cross-site.
        // Requests authenticated by a body token (native) are not CSRF-able and
        // skip this.
        public bool ValidateCsrf(HttpRequest request, out string reason)
        {
            reason = string.Empty;

            if (string.IsNullOrWhiteSpace(request.Headers[CsrfHeader].ToString()))
            {
                reason = "Missing CSRF header.";
                return false;
            }

            var origin = request.Headers.Origin.ToString();
            if (!string.IsNullOrEmpty(origin))
            {
                if (!IsAllowedOrigin(origin))
                {
                    reason = "Origin not allowed.";
                    return false;
                }
            }
            else
            {
                var site = request.Headers["Sec-Fetch-Site"].ToString();
                if (site.Equals("cross-site", StringComparison.OrdinalIgnoreCase))
                {
                    reason = "Cross-site request without Origin.";
                    return false;
                }
            }
            return true;
        }

        public IReadOnlyList<string> AllowedOrigins =>
            _config.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? Array.Empty<string>();

        public bool IsAllowedOrigin(string origin)
        {
            var o = origin.Trim().TrimEnd('/');
            if (AllowedOrigins.Any(a => string.Equals(a.Trim().TrimEnd('/'), o, StringComparison.OrdinalIgnoreCase)))
                return true;

            if (_env.IsDevelopment() && Uri.TryCreate(o, UriKind.Absolute, out var uri))
                return uri.IsLoopback;

            return false;
        }

        // ── Device metadata ───────────────────────────────────────────
        public DeviceInfo BuildDeviceInfo(HttpContext ctx)
        {
            var r = ctx.Request;
            var ua = r.Headers.UserAgent.ToString();
            var platform = r.Headers[PlatformHeader].ToString();
            if (string.IsNullOrWhiteSpace(platform))
                platform = IsNativeClient(r) ? "native" : "web";

            var name = r.Headers[DeviceNameHeader].ToString();
            if (string.IsNullOrWhiteSpace(name)) name = DescribeUserAgent(ua);

            return new DeviceInfo(
                DeviceId: r.Headers[DeviceIdHeader].ToString(),
                DeviceName: name,
                Platform: platform,
                UserAgent: ua,
                IpAddress: ctx.Connection.RemoteIpAddress?.ToString());
        }

        public static string DescribeUserAgent(string? ua)
        {
            if (string.IsNullOrWhiteSpace(ua)) return "Unknown device";
            string os =
                ua.Contains("iPhone") ? "iPhone" :
                ua.Contains("iPad") ? "iPad" :
                ua.Contains("Android") ? "Android" :
                ua.Contains("Windows") ? "Windows" :
                ua.Contains("Macintosh") ? "Mac" :
                ua.Contains("Linux") ? "Linux" : "Unknown OS";
            string browser =
                ua.Contains("Edg/") ? "Edge" :
                ua.Contains("OPR/") ? "Opera" :
                ua.Contains("CriOS") || ua.Contains("Chrome/") ? "Chrome" :
                ua.Contains("FxiOS") || ua.Contains("Firefox/") ? "Firefox" :
                ua.Contains("Safari/") ? "Safari" : "Browser";
            return $"{browser} on {os}";
        }
    }
}
