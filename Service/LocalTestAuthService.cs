using System.Net;
using System.Security.Cryptography;
using System.Text;
using CentralAuthApi.Models;
using Microsoft.Extensions.Options;

namespace CentralAuthApi.Service
{
    /// <summary>
    /// Stateless local-only Admin test identity. Never touches the database, the employee
    /// directory or any external service. Active ONLY when ALL of these hold:
    ///   • the host environment is Development
    ///   • LocalTestAuth:Enabled = true and a password is configured (User Secrets)
    ///   • the connection is loopback AND the Host / Origin / Referer are localhost
    /// In any other situation every method here behaves as if the account does not exist.
    /// </summary>
    public class LocalTestAuthService
    {
        public const string TokenPrefix = "lt.";
        public const string ClaimName = "local_test";
        public const int UserId = -9999;

        private readonly LocalTestAuthSettings _s;
        private readonly SessionSettings _sess;
        private readonly IHostEnvironment _env;
        private readonly byte[] _signingKey;

        public LocalTestAuthService(
            IOptions<LocalTestAuthSettings> s, IOptions<SessionSettings> sess,
            IOptions<JwtSettings> jwt, IHostEnvironment env)
        {
            _s = s.Value; _sess = sess.Value; _env = env;
            // Bound to the JWT key AND the password: rotating either invalidates local sessions.
            _signingKey = SHA256.HashData(Encoding.UTF8.GetBytes(
                "localtest-refresh|" + jwt.Value.Key + "|" + (_s.Password ?? "")));
        }

        // ── gate ─────────────────────────────────────────────────────
        public bool IsConfigured =>
            _env.IsDevelopment() && _s.Enabled && !string.IsNullOrEmpty(_s.Password);

        public bool IsActive(HttpContext ctx) => IsConfigured && IsLocalhostRequest(ctx);

        public static bool IsLocalhostRequest(HttpContext ctx)
        {
            var c = ctx.Connection;
            if (c.RemoteIpAddress == null || !IPAddress.IsLoopback(c.RemoteIpAddress)) return false;
            if (c.LocalIpAddress != null && !IPAddress.IsLoopback(c.LocalIpAddress)) return false;
            if (!IsLoopbackHost(ctx.Request.Host.Host)) return false;
            foreach (var h in new[] { "Origin", "Referer" })
            {
                var v = ctx.Request.Headers[h].ToString();
                if (string.IsNullOrEmpty(v)) continue;
                if (!Uri.TryCreate(v, UriKind.Absolute, out var u) || !IsLoopbackHost(u.Host)) return false;
            }
            return true;
        }

        private static bool IsLoopbackHost(string h) =>
            h.Equals("localhost", StringComparison.OrdinalIgnoreCase) || h == "127.0.0.1" ||
            h == "::1" || h == "[::1]";

        // ── identity ─────────────────────────────────────────────────
        public bool IsTestIdentifier(string identifier) =>
            !string.IsNullOrWhiteSpace(_s.EmployeeCode) &&
            string.Equals(identifier.Trim(), _s.EmployeeCode, StringComparison.OrdinalIgnoreCase);

        public bool VerifyPassword(string candidate)
        {
            var a = SHA256.HashData(Encoding.UTF8.GetBytes(candidate ?? ""));
            var b = SHA256.HashData(Encoding.UTF8.GetBytes(_s.Password ?? ""));
            return CryptographicOperations.FixedTimeEquals(a, b);
        }

        public User BuildUser() => new()
        {
            Id = UserId,
            FullName = _s.FullName,
            Email = _s.Email,
            Username = _s.EmployeeCode,
            EmployeeId = _s.EmployeeCode,
            IsAdmin = true,
            IsApproved = true,
            IsPasswordSet = true,
        };

        public List<UserAppAccess> BuildAccesses() =>
            _s.EnabledApps.Select(k => new UserAppAccess { UserId = UserId, AppKey = k, IsEnabled = true }).ToList();

        // ── stateless refresh token:  lt.<iat>.<exp>.<rm>.<sig> ───────
        public record Issued(string Token, DateTime ExpiresAtUtc, bool RememberMe);

        public Issued IssueRefresh(bool rememberMe, DateTime nowUtc, long? originalIat = null)
        {
            var iat = originalIat ?? new DateTimeOffset(nowUtc).ToUnixTimeSeconds();
            var abs = DateTimeOffset.FromUnixTimeSeconds(iat).UtcDateTime
                .AddDays(rememberMe ? _sess.MaxLifetimeDays : _sess.NonPersistentHours / 24.0);
            var sliding = nowUtc.Add(rememberMe
                ? TimeSpan.FromDays(_sess.SlidingExpirationDays)
                : TimeSpan.FromHours(_sess.NonPersistentHours));
            var exp = sliding < abs ? sliding : abs;
            var expUnix = new DateTimeOffset(exp).ToUnixTimeSeconds();
            var payload = $"{iat}.{expUnix}.{(rememberMe ? 1 : 0)}";
            return new Issued($"{TokenPrefix}{payload}.{Sign(payload)}", exp, rememberMe);
        }

        public bool TryValidateRefresh(string raw, DateTime nowUtc, out bool rememberMe, out long iat)
        {
            rememberMe = false; iat = 0;
            if (!raw.StartsWith(TokenPrefix, StringComparison.Ordinal)) return false;
            var parts = raw[TokenPrefix.Length..].Split('.');
            if (parts.Length != 4) return false;
            var payload = $"{parts[0]}.{parts[1]}.{parts[2]}";
            var expected = Encoding.ASCII.GetBytes(Sign(payload));
            if (!CryptographicOperations.FixedTimeEquals(expected, Encoding.ASCII.GetBytes(parts[3]))) return false;
            if (!long.TryParse(parts[0], out iat) || !long.TryParse(parts[1], out var exp)) return false;
            if (DateTimeOffset.FromUnixTimeSeconds(exp).UtcDateTime <= nowUtc) return false;
            rememberMe = parts[2] == "1";
            return true;
        }

        private string Sign(string payload)
        {
            using var h = new HMACSHA256(_signingKey);
            return Convert.ToBase64String(h.ComputeHash(Encoding.UTF8.GetBytes(payload)))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        public static bool LooksLikeLocalTestToken(string? raw) =>
            raw != null && raw.StartsWith(TokenPrefix, StringComparison.Ordinal);
    }
}
