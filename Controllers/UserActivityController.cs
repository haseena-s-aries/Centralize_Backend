using CentralAuthApi.Authorization;
using CentralAuthApi.Data;
using CentralAuthApi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

namespace CentralAuthApi.Controllers
{
    /// <summary>
    /// Recording (any signed-in user, own activity only) and reporting (admin only).
    /// Only verified facts are stored: server-recorded logins, server-authorised launches, and
    /// foreground seconds reported by the app while it is visible, focused and in use.
    /// </summary>
    [ApiController]
    [Route("user-activity")]
    public class UserActivityController : ControllerBase
    {
        public const int MaxForegroundSecondsPerEvent = 65;   // one 60 s heartbeat + jitter
        public static readonly string[] Modules =
        {
            "dashboard", "administration", "bugreports", "developerdocs", "hiring", "travel",
            "emailcontacts", "padeye", "visitingcard", "plasma_phase2", "settings", "notifications",
        };
        private static readonly string[] LaunchableApps =
            { "hiring", "travel", "emailcontacts", "padeye", "visitingcard", "plasma_phase2" };

        private readonly AuthDbContext _db;
        private readonly TimeProvider _time;
        public UserActivityController(AuthDbContext db, TimeProvider time) { _db = db; _time = time; }

        private int? CallerId() =>
            int.TryParse(User.FindFirst(ClaimTypes.NameIdentifier)?.Value, out var i) ? i : null;

        // ── recording ──────────────────────────────────────────────────
        public class EventDto
        {
            public string? Kind { get; set; }
            public string? Module { get; set; }
            public int Seconds { get; set; }
        }

        [Authorize]
        [HttpPost("event")]
        public async Task<IActionResult> Record([FromBody] EventDto dto)
        {
            var uid = CallerId();
            if (uid == null) return Unauthorized();
            var kind = dto.Kind?.Trim().ToLowerInvariant() ?? "";
            if (!ActivityKinds.ClientKinds.Contains(kind)) return BadRequest(new { error = "Unknown activity kind." });
            var module = dto.Module?.Trim().ToLowerInvariant() ?? "";
            if (!Modules.Contains(module)) return BadRequest(new { error = "Unknown module." });

            var seconds = 0;
            if (kind == ActivityKinds.Foreground)
            {
                if (dto.Seconds < 1 || dto.Seconds > MaxForegroundSecondsPerEvent)
                    return BadRequest(new { error = $"Foreground seconds must be 1–{MaxForegroundSecondsPerEvent}." });
                seconds = dto.Seconds;
                // A client cannot report more foreground time than has actually elapsed.
                var now = _time.GetUtcNow().UtcDateTime;
                var windowStart = now.AddMinutes(-10);
                var recent = await _db.UserActivityEvents.Where(a => a.UserId == uid && a.Kind == ActivityKinds.Foreground && a.OccurredAtUtc >= windowStart).SumAsync(a => (int?)a.Seconds) ?? 0;
                if (recent + seconds > 10 * 60 + MaxForegroundSecondsPerEvent)
                    return StatusCode(429, new { error = "Too much foreground time reported." });
            }

            _db.UserActivityEvents.Add(new UserActivityEvent
            {
                UserId = uid.Value, Kind = kind, Module = module, Seconds = seconds,
                OccurredAtUtc = _time.GetUtcNow().UtcDateTime,
            });
            await _db.SaveChangesAsync();
            return NoContent();
        }

        public class LaunchDto { public string? AppKey { get; set; } }

        /// <summary>Server-side verification that the caller may launch an app; recorded only when authorised.</summary>
        [Authorize]
        [HttpPost("launch")]
        public async Task<IActionResult> Launch([FromBody] LaunchDto dto)
        {
            var uid = CallerId();
            if (uid == null) return Unauthorized();
            var key = dto.AppKey?.Trim().ToLowerInvariant() ?? "";
            if (!LaunchableApps.Contains(key)) return BadRequest(new { error = "Unknown application." });

            var user = await _db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == uid);
            if (user == null || !user.IsApproved) return Forbid();
            var allowed = user.IsAdmin ||
                await _db.UserAppAccesses.AnyAsync(a => a.UserId == uid && a.AppKey == key && a.IsEnabled);
            if (!allowed) return StatusCode(403, new { error = "You do not have access to this application." });

            _db.UserActivityEvents.Add(new UserActivityEvent
            {
                UserId = uid.Value, Kind = ActivityKinds.Launch, Module = key,
                OccurredAtUtc = _time.GetUtcNow().UtcDateTime,
            });
            await _db.SaveChangesAsync();
            return NoContent();
        }

        // ── reporting (admin only) ─────────────────────────────────────
        [Authorize(Policy = Policies.AdminOnly)]
        [HttpGet("users")]
        public async Task<IActionResult> Users()
        {
            var rows = await _db.Users.AsNoTracking().OrderBy(u => u.FullName)
                .Select(u => new { u.Id, name = u.FullName, employeeCode = u.EmployeeId ?? u.Username })
                .ToListAsync();
            return Ok(rows);
        }

        private record Period(DateTime From, DateTime To);

        private bool TryPeriod(DateTime? from, DateTime? to, out Period period, out string error)
        {
            error = "";
            var end = (to ?? _time.GetUtcNow().UtcDateTime).ToUniversalTime();
            var start = (from ?? end.AddDays(-7)).ToUniversalTime();
            period = new Period(start, end);
            if (start >= end) { error = "The start of the range must be before its end."; return false; }
            if ((end - start).TotalDays > 400) { error = "The range is too long (max 400 days)."; return false; }
            return true;
        }

        private IQueryable<UserActivityEvent> Scope(Period p, int? userId, string? search)
        {
            var q = _db.UserActivityEvents.AsNoTracking().Where(a => a.OccurredAtUtc >= p.From && a.OccurredAtUtc < p.To);
            if (userId.HasValue) q = q.Where(a => a.UserId == userId.Value);
            if (!string.IsNullOrWhiteSpace(search))
            {
                var s = search.Trim();
                q = q.Where(a => a.User.FullName.Contains(s) || (a.User.EmployeeId != null && a.User.EmployeeId.Contains(s))
                                 || (a.User.Username != null && a.User.Username.Contains(s)));
            }
            return q;
        }

        [Authorize(Policy = Policies.AdminOnly)]
        [HttpGet("summary")]
        public async Task<IActionResult> Summary([FromQuery] DateTime? from, [FromQuery] DateTime? to,
            [FromQuery] int? userId, [FromQuery] string? search)
        {
            if (!TryPeriod(from, to, out var p, out var err)) return BadRequest(new { error = err });
            var events = await Scope(p, userId, search)
                .Select(a => new { a.UserId, a.Kind, a.Module, a.Seconds, a.OccurredAtUtc }).ToListAsync();

            var trackingStarted = await _db.UserActivityEvents.AsNoTracking()
                .MinAsync(a => (DateTime?)a.OccurredAtUtc);

            // Users in scope = everyone matching the search/user filter (so inactive users show as "No activity").
            var uq = _db.Users.AsNoTracking().AsQueryable();
            if (userId.HasValue) uq = uq.Where(u => u.Id == userId.Value);
            if (!string.IsNullOrWhiteSpace(search))
            {
                var s = search.Trim();
                uq = uq.Where(u => u.FullName.Contains(s) || (u.EmployeeId != null && u.EmployeeId.Contains(s))
                                   || (u.Username != null && u.Username.Contains(s)));
            }
            var users = await uq.Select(u => new { u.Id, u.FullName, code = u.EmployeeId ?? u.Username }).ToListAsync();
            var byUser = events.GroupBy(e => e.UserId).ToDictionary(g => g.Key, g => g.ToList());

            var rows = users.Select(u =>
            {
                byUser.TryGetValue(u.Id, out var ev);
                ev ??= new();
                var fg = ev.Where(e => e.Kind == ActivityKinds.Foreground).ToList();
                var most = ev.Where(e => e.Module != null && e.Kind != ActivityKinds.Login)
                    .GroupBy(e => e.Module!)
                    .Select(g => new { m = g.Key, secs = g.Where(x => x.Kind == ActivityKinds.Foreground).Sum(x => x.Seconds), n = g.Count() })
                    .OrderByDescending(x => x.secs).ThenByDescending(x => x.n).FirstOrDefault();
                var last = ev.Count == 0 ? (DateTime?)null : ev.Max(e => e.OccurredAtUtc);
                var logins = ev.Count(e => e.Kind == ActivityKinds.Login);
                // Coverage: what was actually measured for this person in the period.
                var coverage = fg.Count > 0 ? "Tracked"
                    : ev.Count > 0 ? "Partial"            // logins / visits / launches only
                    : "No activity";
                return new
                {
                    userId = u.Id, name = u.FullName, employeeCode = u.code,
                    logins, recordedSeconds = fg.Sum(e => e.Seconds),
                    mostUsedModule = most?.m, lastActivityUtc = last, coverage,
                };
            }).OrderByDescending(r => r.recordedSeconds).ThenBy(r => r.name).ToList();

            return Ok(new
            {
                periodFromUtc = p.From, periodToUtc = p.To,
                trackingStartedUtc = trackingStarted,
                cards = new
                {
                    matchingUsers = users.Count,
                    successfulLogins = events.Count(e => e.Kind == ActivityKinds.Login),
                    recordedActiveSeconds = events.Where(e => e.Kind == ActivityKinds.Foreground).Sum(e => e.Seconds),
                    moduleVisits = events.Count(e => e.Kind == ActivityKinds.Visit),
                    launchAuthorizations = events.Count(e => e.Kind == ActivityKinds.Launch),
                },
                coverageNote = "Recorded time is foreground use of the Centralised App only (visible, focused, not idle). " +
                               "Time inside external applications is not measured. Usage is not a measure of productivity.",
                users = rows,
            });
        }

        [Authorize(Policy = Policies.AdminOnly)]
        [HttpGet("modules")]
        public async Task<IActionResult> ModuleAnalytics([FromQuery] DateTime? from, [FromQuery] DateTime? to,
            [FromQuery] int? userId, [FromQuery] string? search)
        {
            if (!TryPeriod(from, to, out var p, out var err)) return BadRequest(new { error = err });
            var events = await Scope(p, userId, search)
                .Where(a => a.Module != null)
                .Select(a => new { a.UserId, a.Kind, Module = a.Module!, a.Seconds }).ToListAsync();
            var rows = events.GroupBy(e => e.Module).Select(g => new
            {
                module = g.Key,
                visits = g.Count(e => e.Kind == ActivityKinds.Visit),
                recordedSeconds = g.Where(e => e.Kind == ActivityKinds.Foreground).Sum(e => e.Seconds),
                launchAuthorizations = g.Count(e => e.Kind == ActivityKinds.Launch),
                uniqueUsers = g.Select(e => e.UserId).Distinct().Count(),
            }).OrderByDescending(r => r.recordedSeconds).ThenByDescending(r => r.visits).ToList();
            return Ok(new { periodFromUtc = p.From, periodToUtc = p.To, modules = rows });
        }
    }
}
