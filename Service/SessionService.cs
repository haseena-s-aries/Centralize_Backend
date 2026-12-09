using CentralAuthApi.Data;
using CentralAuthApi.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using System.Text;

namespace CentralAuthApi.Services
{
    public enum RefreshStatus
    {
        Ok,
        /// <summary>Malformed, unknown, or the session row no longer exists.</summary>
        Invalid,
        Expired,
        Revoked,
        AccountDisabled,
        /// <summary>An already-rotated token was replayed after the grace window.</summary>
        TokenReuse
    }

    public sealed record DeviceInfo(
        string? DeviceId,
        string? DeviceName,
        string Platform,
        string? UserAgent,
        string? IpAddress);

    public sealed class RefreshResult
    {
        public RefreshStatus Status { get; init; }
        public UserSession? Session { get; init; }
        public User? User { get; init; }
        public List<UserAppAccess> Accesses { get; init; } = new();

        /// <summary>
        /// The new refresh token (<c>sessionId.secret</c>). Null when no
        /// rotation took place (grace-window replay by a cookie client — the
        /// browser already holds the winning token).
        /// </summary>
        public string? NewRefreshToken { get; init; }

        public bool IsTerminal => Status != RefreshStatus.Ok;
    }

    /// <summary>
    /// Device-wise refresh-token sessions: hashed storage, rotation with
    /// reuse detection, sliding expiry and a hard maximum lifetime.
    /// </summary>
    public class SessionService
    {
        private readonly AuthDbContext _db;
        private readonly SessionSettings _settings;
        private readonly TimeProvider _time;
        private readonly ILogger<SessionService> _logger;

        public SessionService(
            AuthDbContext db,
            IOptions<SessionSettings> settings,
            TimeProvider time,
            ILogger<SessionService> logger)
        {
            _db = db;
            _settings = settings.Value;
            _time = time;
            _logger = logger;
        }

        private DateTime Now => _time.GetUtcNow().UtcDateTime;

        // ─────────────────────────────────────────────────────────────
        // Create (login)
        // ─────────────────────────────────────────────────────────────
        public async Task<(UserSession Session, string RefreshToken)> CreateAsync(
            User user, bool rememberMe, DeviceInfo device, CancellationToken ct = default)
        {
            var now = Now;
            var deviceId = NormalizeDeviceId(device.DeviceId);

            // One active session per device: a new login replaces the old one.
            var sameDevice = await _db.UserSessions
                .Where(s => s.UserId == user.Id && s.DeviceId == deviceId && s.RevokedAtUtc == null)
                .ToListAsync(ct);
            foreach (var old in sameDevice) Revoke(old, "replaced", now);

            // Housekeeping: drop long-dead rows for this user.
            var staleExpiry = now.AddDays(-7);
            var staleRevoked = now.AddDays(-30);
            var dead = await _db.UserSessions
                .Where(s => s.UserId == user.Id &&
                            (s.AbsoluteExpiresAtUtc < staleExpiry ||
                             s.ExpiresAtUtc < staleExpiry ||
                             (s.RevokedAtUtc != null && s.RevokedAtUtc < staleRevoked)))
                .ToListAsync(ct);
            _db.UserSessions.RemoveRange(dead);

            // Cap the number of devices; the least recently used are signed out.
            if (_settings.MaxSessionsPerUser > 0)
            {
                var active = await _db.UserSessions
                    .Where(s => s.UserId == user.Id && s.RevokedAtUtc == null && s.ExpiresAtUtc > now)
                    .OrderByDescending(s => s.LastUsedAtUtc)
                    .ToListAsync(ct);
                foreach (var extra in active.Skip(Math.Max(0, _settings.MaxSessionsPerUser - 1)))
                    Revoke(extra, "device_limit", now);
            }

            var (sliding, absolute) = Lifetimes(rememberMe);
            var absoluteExpiry = now + absolute;
            var secret = NewSecret();

            var session = new UserSession
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                TokenHash = Hash(secret),
                CreatedAtUtc = now,
                LastUsedAtUtc = now,
                LastRotatedAtUtc = now,
                AbsoluteExpiresAtUtc = absoluteExpiry,
                ExpiresAtUtc = Min(now + sliding, absoluteExpiry),
                RememberMe = rememberMe,
                DeviceId = deviceId,
                DeviceName = Truncate(device.DeviceName, 200),
                Platform = NormalizePlatform(device.Platform),
                UserAgent = Truncate(device.UserAgent, 512),
                IpAddress = Truncate(device.IpAddress, 45),
            };
            _db.UserSessions.Add(session);
            await _db.SaveChangesAsync(ct);

            return (session, Compose(session.Id, secret));
        }

        // ─────────────────────────────────────────────────────────────
        // Refresh (rotation)
        // ─────────────────────────────────────────────────────────────
        public async Task<RefreshResult> RefreshAsync(
            string? rawToken, bool rotateOnReplay, DeviceInfo? device = null, CancellationToken ct = default)
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    return await RefreshOnceAsync(rawToken, rotateOnReplay, device, ct);
                }
                catch (DbUpdateConcurrencyException) when (attempt < 2)
                {
                    // Another request rotated this session at the same instant.
                    // Re-read: our token is now the "previous" one, which the
                    // grace window handles.
                    _db.ChangeTracker.Clear();
                }
            }
        }

        private async Task<RefreshResult> RefreshOnceAsync(
            string? rawToken, bool rotateOnReplay, DeviceInfo? device, CancellationToken ct)
        {
            if (!TryParse(rawToken, out var sessionId, out var secret))
                return new RefreshResult { Status = RefreshStatus.Invalid };

            var session = await _db.UserSessions
                .Include(s => s.User)
                .FirstOrDefaultAsync(s => s.Id == sessionId, ct);
            if (session == null)
                return new RefreshResult { Status = RefreshStatus.Invalid };

            var now = Now;

            var presented = Hash(secret);
            var isCurrent = FixedEquals(presented, session.TokenHash);
            var isPrevious = !isCurrent && session.PreviousTokenHash != null &&
                             FixedEquals(presented, session.PreviousTokenHash);

            // A wrong secret proves nothing about the session — don't touch it.
            if (!isCurrent && !isPrevious)
                return new RefreshResult { Status = RefreshStatus.Invalid };

            if (session.RevokedAtUtc != null)
            {
                return new RefreshResult
                {
                    Status = session.RevokedReason == "account_disabled"
                        ? RefreshStatus.AccountDisabled
                        : RefreshStatus.Revoked
                };
            }

            if (now >= session.ExpiresAtUtc || now >= session.AbsoluteExpiresAtUtc)
            {
                Revoke(session, "expired", now);
                await _db.SaveChangesAsync(ct);
                return new RefreshResult { Status = RefreshStatus.Expired };
            }

            // An old token coming back after the grace window means two parties
            // hold it — one of them may be an attacker. Kill the session.
            if (isPrevious &&
                now - session.LastRotatedAtUtc > TimeSpan.FromSeconds(_settings.RotationGraceSeconds))
            {
                _logger.LogWarning(
                    "Refresh token reuse detected for session {SessionId} (user {UserId}); revoking.",
                    session.Id, session.UserId);
                Revoke(session, "token_reuse", now);
                await _db.SaveChangesAsync(ct);
                return new RefreshResult { Status = RefreshStatus.TokenReuse };
            }

            var user = session.User;
            if (!await IsAccountActiveAsync(user, ct))
            {
                Revoke(session, "account_disabled", now);
                await _db.SaveChangesAsync(ct);
                return new RefreshResult { Status = RefreshStatus.AccountDisabled };
            }

            // ── Success: slide expiry, rotate, re-read app access ────
            var (sliding, _) = Lifetimes(session.RememberMe);
            session.LastUsedAtUtc = now;
            session.ExpiresAtUtc = Min(now + sliding, session.AbsoluteExpiresAtUtc);
            if (device != null)
            {
                session.IpAddress = Truncate(device.IpAddress, 45) ?? session.IpAddress;
                session.UserAgent = Truncate(device.UserAgent, 512) ?? session.UserAgent;
            }

            string? newToken = null;
            if (isCurrent)
            {
                var next = NewSecret();
                session.PreviousTokenHash = session.TokenHash;
                session.TokenHash = Hash(next);
                session.LastRotatedAtUtc = now;
                session.RotationCount++;
                newToken = Compose(session.Id, next);
            }
            else if (rotateOnReplay)
            {
                // Native client whose previous response was lost: it never saw
                // the token we issued, so issue another. PreviousTokenHash and
                // LastRotatedAtUtc stay put so the grace window is not extended.
                var next = NewSecret();
                session.TokenHash = Hash(next);
                session.RotationCount++;
                newToken = Compose(session.Id, next);
            }
            // else: cookie client replaying inside the grace window — the
            // browser's cookie jar already holds the winner's token; issue
            // only a fresh access token.

            await _db.SaveChangesAsync(ct);

            var accesses = await _db.UserAppAccesses
                .AsNoTracking()
                .Where(a => a.UserId == user.Id)
                .ToListAsync(ct);

            return new RefreshResult
            {
                Status = RefreshStatus.Ok,
                Session = session,
                User = user,
                Accesses = accesses,
                NewRefreshToken = newToken,
            };
        }

        // ─────────────────────────────────────────────────────────────
        // Revocation / listing
        // ─────────────────────────────────────────────────────────────

        /// <summary>Logout using the refresh token the client holds.</summary>
        public async Task<bool> RevokeByTokenAsync(string? rawToken, string reason, CancellationToken ct = default)
        {
            if (!TryParse(rawToken, out var id, out var secret)) return false;
            var session = await _db.UserSessions.FirstOrDefaultAsync(s => s.Id == id, ct);
            if (session == null) return false;

            var h = Hash(secret);
            var matches = FixedEquals(h, session.TokenHash) ||
                          (session.PreviousTokenHash != null && FixedEquals(h, session.PreviousTokenHash));
            if (!matches) return false;

            if (session.RevokedAtUtc == null)
            {
                Revoke(session, reason, Now);
                await _db.SaveChangesAsync(ct);
            }
            return true;
        }

        /// <summary>Revoke one of a user's own sessions by id.</summary>
        public async Task<bool> RevokeAsync(int userId, Guid sessionId, string reason, CancellationToken ct = default)
        {
            var session = await _db.UserSessions
                .FirstOrDefaultAsync(s => s.Id == sessionId && s.UserId == userId, ct);
            if (session == null) return false;
            if (session.RevokedAtUtc == null)
            {
                Revoke(session, reason, Now);
                await _db.SaveChangesAsync(ct);
            }
            return true;
        }

        public async Task<int> RevokeAllForUserAsync(
            int userId, string reason, Guid? except = null, CancellationToken ct = default)
        {
            var now = Now;
            var sessions = await _db.UserSessions
                .Where(s => s.UserId == userId && s.RevokedAtUtc == null && s.Id != except)
                .ToListAsync(ct);
            foreach (var s in sessions) Revoke(s, reason, now);
            if (sessions.Count > 0) await _db.SaveChangesAsync(ct);
            return sessions.Count;
        }

        public async Task<List<UserSession>> ListActiveAsync(int userId, CancellationToken ct = default)
        {
            var now = Now;
            return await _db.UserSessions
                .AsNoTracking()
                .Where(s => s.UserId == userId && s.RevokedAtUtc == null &&
                            s.ExpiresAtUtc > now && s.AbsoluteExpiresAtUtc > now)
                .OrderByDescending(s => s.LastUsedAtUtc)
                .ToListAsync(ct);
        }

        /// <summary>Same rules login applies: approved, and (for employee-code users) active in HR master.</summary>
        public async Task<bool> IsAccountActiveAsync(User user, CancellationToken ct = default)
        {
            if (!user.IsApproved) return false;
            if (string.IsNullOrWhiteSpace(user.EmployeeId)) return true;

            var code = user.EmployeeId.Trim().ToLower();
            var master = await _db.EmployeeMasters
                .AsNoTracking()
                .FirstOrDefaultAsync(e => e.EmployeeCode != null && e.EmployeeCode.ToLower() == code, ct);
            if (master == null) return true;
            return string.Equals(master.Status?.Trim(), "active", StringComparison.OrdinalIgnoreCase);
        }

        // ─────────────────────────────────────────────────────────────
        // Helpers
        // ─────────────────────────────────────────────────────────────
        public (TimeSpan Sliding, TimeSpan Absolute) Lifetimes(bool rememberMe) =>
            rememberMe
                ? (TimeSpan.FromDays(_settings.SlidingExpirationDays), TimeSpan.FromDays(_settings.MaxLifetimeDays))
                : (TimeSpan.FromHours(_settings.NonPersistentHours), TimeSpan.FromHours(_settings.NonPersistentHours));

        private static void Revoke(UserSession s, string reason, DateTime now)
        {
            s.RevokedAtUtc = now;
            s.RevokedReason = reason;
        }

        private static DateTime Min(DateTime a, DateTime b) => a <= b ? a : b;

        private static string NewSecret() => Base64Url(RandomNumberGenerator.GetBytes(32));

        private static string Compose(Guid id, string secret) => $"{id:N}.{secret}";

        public static bool TryParse(string? raw, out Guid id, out string secret)
        {
            id = Guid.Empty;
            secret = string.Empty;
            if (string.IsNullOrWhiteSpace(raw) || raw.Length > 200) return false;
            var dot = raw.IndexOf('.');
            if (dot != 32) return false;
            if (!Guid.TryParseExact(raw.AsSpan(0, 32), "N", out id)) return false;
            secret = raw[(dot + 1)..];
            return secret.Length is >= 20 and <= 100;
        }

        public static string Hash(string secret) =>
            Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

        private static bool FixedEquals(string a, string b) =>
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

        private static string Base64Url(byte[] bytes) =>
            Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        private static string? Truncate(string? v, int max) =>
            string.IsNullOrEmpty(v) ? null : (v.Length <= max ? v : v[..max]);

        private static string NormalizeDeviceId(string? id)
        {
            var cleaned = new string((id ?? "").Where(c => char.IsLetterOrDigit(c) || c is '-' or '_').ToArray());
            if (cleaned.Length == 0) return Guid.NewGuid().ToString("N");
            return cleaned.Length <= 100 ? cleaned : cleaned[..100];
        }

        private static string NormalizePlatform(string? p) => (p ?? "web").ToLowerInvariant() switch
        {
            "android" => "android",
            "ios" => "ios",
            "native" => "native",
            _ => "web",
        };
    }
}
