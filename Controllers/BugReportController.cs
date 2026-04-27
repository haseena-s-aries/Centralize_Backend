//using CentralAuthApi.Data;
//using CentralAuthApi.Dto;
//using CentralAuthApi.Models;
//using CentralAuthApi.Service;
//using Microsoft.AspNetCore.Mvc;
//using Microsoft.AspNetCore.RateLimiting;
//using Microsoft.EntityFrameworkCore;
//using System.Security.Claims;

//namespace CentralAuthApi.Controllers
//{
//    /// <summary>
//    /// Internal Bug / Issue Reporting System.
//    ///
//    /// Roles assumed (same as rest of your app):
//    ///   User  — can submit reports, comment on their own, close their resolved reports
//    ///   Developer / Admin — can view all, assign, change status, add internal notes
//    ///
//    /// Auth: all endpoints require a valid JWT (set up your [Authorize] policy as needed).
//    /// For now they read UserId / Role from JWT claims — adjust claim names to match your
//    /// JwtTokenService.GenerateToken() output.
//    /// </summary>
//    [ApiController]
//    [Route("bug-reports")]
//    // [Authorize]   ← uncomment once JWT middleware is wired up
//    public class BugReportController : ControllerBase
//    {
//        private readonly AuthDbContext _db;
//        private readonly IEmailService _emailService;
//        private readonly ILogger<BugReportController> _logger;

//        // Roles that may manage reports (assign, force-status, see internal notes)
//        private static readonly string[] StaffRoles = { "Admin", "Developer", "Support" };

//        public BugReportController(
//            AuthDbContext db,
//            IEmailService emailService,
//            ILogger<BugReportController> logger)
//        {
//            _db = db;
//            _emailService = emailService;
//            _logger = logger;
//        }

//        // ================================================================
//        // HELPERS — extract caller identity from JWT claims
//        // ================================================================

//        private int GetUserId()
//        {
//            var raw = User.FindFirstValue(ClaimTypes.NameIdentifier)
//                   ?? User.FindFirstValue("sub")
//                   ?? User.FindFirstValue("id");
//            return int.TryParse(raw, out var id) ? id : 0;
//        }

//        private string GetUserName() =>
//            User.FindFirstValue(ClaimTypes.Name)
//            ?? User.FindFirstValue("name")
//            ?? "Unknown";

//        private string? GetUserEmail() =>
//            User.FindFirstValue(ClaimTypes.Email)
//            ?? User.FindFirstValue("email");

//        private string GetUserRole() =>
//            User.FindFirstValue(ClaimTypes.Role)
//            ?? User.FindFirstValue("role")
//            ?? "User";

//        private bool IsStaff() =>
//            StaffRoles.Contains(GetUserRole(), StringComparer.OrdinalIgnoreCase);

//        // ================================================================
//        // POST /bug-reports
//        // Any authenticated user can submit a report.
//        // ================================================================
//        [HttpPost]
//        [EnableRateLimiting("auth")]
//        public async Task<IActionResult> Create([FromBody] CreateBugReportDto dto)
//        {
//            if (!ModelState.IsValid)
//                return BadRequest(ModelState);

//            var report = new BugReport
//            {
//                Title = dto.Title.Trim(),
//                Description = dto.Description.Trim(),
//                Type = dto.Type,
//                Priority = dto.Priority,
//                AppName = dto.AppName?.Trim(),
//                Location = dto.Location?.Trim(),
//                StepsToReproduce = dto.StepsToReproduce?.Trim(),
//                Status = ReportStatus.Open,
//                ReportedByUserId = GetUserId(),
//                ReportedByName = GetUserName(),
//                ReportedByEmail = GetUserEmail(),
//            };

//            _db.Set<BugReport>().Add(report);
//            await _db.SaveChangesAsync();

//            // Notify admins/developers of new report
//            await NotifyStaffAsync(report, "New report submitted");

//            _logger.LogInformation(
//                "Bug report #{Id} created by user {User} [{Type}]",
//                report.Id, report.ReportedByName, report.Type);

//            return StatusCode(201, new
//            {
//                message = "Report submitted successfully.",
//                reportId = report.Id,
//                status = report.Status.ToString()
//            });
//        }

//        // ================================================================
//        // GET /bug-reports
//        // Staff → all reports.  User → only their own.
//        // Query params: status, type, priority, appName, assignedToMe
//        // ================================================================
//        [HttpGet]
//        public async Task<IActionResult> GetAll(
//            [FromQuery] ReportStatus? status,
//            [FromQuery] ReportType? type,
//            [FromQuery] ReportPriority? priority,
//            [FromQuery] string? appName,
//            [FromQuery] bool assignedToMe = false,
//            [FromQuery] int page = 1,
//            [FromQuery] int pageSize = 20)
//        {
//            pageSize = Math.Clamp(pageSize, 1, 100);
//            page = Math.Max(1, page);

//            var query = _db.Set<BugReport>()
//                           .Include(r => r.Comments)
//                           .AsQueryable();

//            // Non-staff can only see their own reports
//            if (!IsStaff())
//                query = query.Where(r => r.ReportedByUserId == GetUserId());

//            if (status.HasValue)
//                query = query.Where(r => r.Status == status.Value);

//            if (type.HasValue)
//                query = query.Where(r => r.Type == type.Value);

//            if (priority.HasValue)
//                query = query.Where(r => r.Priority == priority.Value);

//            if (!string.IsNullOrWhiteSpace(appName))
//                query = query.Where(r => r.AppName != null &&
//                                         r.AppName.ToLower().Contains(appName.ToLower()));

//            if (assignedToMe && IsStaff())
//                query = query.Where(r => r.AssignedToUserId == GetUserId());

//            var total = await query.CountAsync();

//            var items = await query
//                .OrderByDescending(r => r.UpdatedAt)
//                .Skip((page - 1) * pageSize)
//                .Take(pageSize)
//                .Select(r => new BugReportSummaryDto
//                {
//                    Id = r.Id,
//                    Title = r.Title,
//                    Type = r.Type,
//                    Status = r.Status,
//                    Priority = r.Priority,
//                    AppName = r.AppName,
//                    ReportedByName = r.ReportedByName,
//                    AssignedToName = r.AssignedToName,
//                    CommentCount = r.Comments.Count,
//                    CreatedAt = r.CreatedAt,
//                    UpdatedAt = r.UpdatedAt
//                })
//                .ToListAsync();

//            return Ok(new
//            {
//                total,
//                page,
//                pageSize,
//                totalPages = (int)Math.Ceiling((double)total / pageSize),
//                items
//            });
//        }

//        // ================================================================
//        // GET /bug-reports/{id}
//        // ================================================================
//        [HttpGet("{id:int}")]
//        public async Task<IActionResult> GetById(int id)
//        {
//            var report = await _db.Set<BugReport>()
//                .Include(r => r.Comments)
//                .FirstOrDefaultAsync(r => r.Id == id);

//            if (report == null)
//                return NotFound(new { error = "Report not found." });

//            // Non-staff can only see their own
//            if (!IsStaff() && report.ReportedByUserId != GetUserId())
//                return Forbid();

//            var isStaff = IsStaff();

//            var dto = new BugReportDetailDto
//            {
//                Id = report.Id,
//                Title = report.Title,
//                Description = report.Description,
//                Type = report.Type,
//                Status = report.Status,
//                Priority = report.Priority,
//                AppName = report.AppName,
//                Location = report.Location,
//                StepsToReproduce = report.StepsToReproduce,
//                ReportedByName = report.ReportedByName,
//                AssignedToName = report.AssignedToName,
//                ResolutionNote = report.ResolutionNote,
//                CommentCount = report.Comments.Count,
//                CreatedAt = report.CreatedAt,
//                UpdatedAt = report.UpdatedAt,
//                ResolvedAt = report.ResolvedAt,
//                ClosedAt = report.ClosedAt,
//                Comments = report.Comments
//                    .Where(c => isStaff || !c.IsInternal) // hide internal notes from reporters
//                    .OrderBy(c => c.CreatedAt)
//                    .Select(c => new BugCommentDto
//                    {
//                        Id = c.Id,
//                        Body = c.Body,
//                        AuthorName = c.AuthorName,
//                        IsInternal = c.IsInternal,
//                        CreatedAt = c.CreatedAt
//                    })
//                    .ToList()
//            };

//            return Ok(dto);
//        }

//        // ================================================================
//        // PATCH /bug-reports/{id}/assign
//        // Staff only — assign report to a developer
//        // ================================================================
//        [HttpPatch("{id:int}/assign")]
//        public async Task<IActionResult> Assign(int id, [FromBody] AssignBugReportDto dto)
//        {
//            if (!IsStaff())
//                return Forbid();

//            var report = await _db.Set<BugReport>().FindAsync(id);
//            if (report == null)
//                return NotFound(new { error = "Report not found." });

//            var assignee = await _db.Users.FindAsync(dto.AssignedToUserId);
//            if (assignee == null)
//                return BadRequest(new { error = "Assignee user not found." });

//            var prevAssignee = report.AssignedToName;
//            report.AssignedToUserId = assignee.Id;
//            report.AssignedToName = assignee.FullName;
//            report.UpdatedAt = DateTime.UtcNow;

//            if (report.Status == ReportStatus.Open)
//                report.Status = ReportStatus.InProgress;

//            await _db.SaveChangesAsync();

//            // Notify the assignee
//            if (!string.IsNullOrWhiteSpace(assignee.Email))
//            {
//                await SendEmailSafe(
//                    assignee.Email,
//                    $"[Bug #{report.Id}] Assigned to you",
//                    $"<p>Hi {assignee.FullName},</p>" +
//                    $"<p>Bug report <strong>#{report.Id}: {report.Title}</strong> has been assigned to you.</p>" +
//                    $"<p><b>Priority:</b> {report.Priority} | <b>App:</b> {report.AppName ?? "N/A"}</p>");
//            }

//            _logger.LogInformation(
//                "Report #{Id} assigned to {Name} by {By}",
//                id, assignee.FullName, GetUserName());

//            return Ok(new
//            {
//                message = "Report assigned.",
//                assignedTo = assignee.FullName,
//                status = report.Status.ToString()
//            });
//        }

//        // ================================================================
//        // PATCH /bug-reports/{id}/status
//        // Staff can set any status; reporters can only set Open→Closed (to
//        // confirm a resolution) or add WaitingForInfo context.
//        // ================================================================
//        [HttpPatch("{id:int}/status")]
//        public async Task<IActionResult> ChangeStatus(int id, [FromBody] ChangeStatusDto dto)
//        {
//            var report = await _db.Set<BugReport>().FindAsync(id);
//            if (report == null)
//                return NotFound(new { error = "Report not found." });

//            var isOwner = report.ReportedByUserId == GetUserId();
//            var isStaff = IsStaff();

//            if (!isStaff && !isOwner)
//                return Forbid();

//            // Reporters may only close their own resolved reports
//            if (!isStaff)
//            {
//                if (dto.Status != ReportStatus.Closed || report.Status != ReportStatus.Resolved)
//                    return StatusCode(403, new
//                    {
//                        error = "You can only close a report that has been marked Resolved."
//                    });
//            }

//            // Require a note when resolving or marking Won't Fix
//            if ((dto.Status == ReportStatus.Resolved || dto.Status == ReportStatus.WontFix)
//                && string.IsNullOrWhiteSpace(dto.Note))
//                return BadRequest(new { error = "A resolution note is required for this status." });

//            var previousStatus = report.Status;
//            report.Status = dto.Status;
//            report.UpdatedAt = DateTime.UtcNow;

//            if (!string.IsNullOrWhiteSpace(dto.Note))
//                report.ResolutionNote = dto.Note.Trim();

//            if (dto.Status == ReportStatus.Resolved)
//                report.ResolvedAt = DateTime.UtcNow;

//            if (dto.Status == ReportStatus.Closed)
//                report.ClosedAt = DateTime.UtcNow;

//            await _db.SaveChangesAsync();

//            // Notify the reporter of status changes
//            await NotifyReporterAsync(report, previousStatus, dto.Status);

//            _logger.LogInformation(
//                "Report #{Id} status changed {From} → {To} by {By}",
//                id, previousStatus, dto.Status, GetUserName());

//            return Ok(new
//            {
//                message = "Status updated.",
//                status = report.Status.ToString()
//            });
//        }

//        // ================================================================
//        // POST /bug-reports/{id}/comments
//        // Both reporters and staff can comment.
//        // Only staff can post internal notes.
//        // ================================================================
//        [HttpPost("{id:int}/comments")]
//        [EnableRateLimiting("auth")]
//        public async Task<IActionResult> AddComment(int id, [FromBody] AddCommentDto dto)
//        {
//            if (string.IsNullOrWhiteSpace(dto?.Body))
//                return BadRequest(new { error = "Comment body is required." });

//            var report = await _db.Set<BugReport>().FindAsync(id);
//            if (report == null)
//                return NotFound(new { error = "Report not found." });

//            var isOwner = report.ReportedByUserId == GetUserId();
//            var isStaff = IsStaff();

//            if (!isStaff && !isOwner)
//                return Forbid();

//            // Only staff can post internal notes
//            if (dto.IsInternal && !isStaff)
//                return StatusCode(403, new { error = "Only staff can post internal notes." });

//            var comment = new BugComment
//            {
//                BugReportId = id,
//                Body = dto.Body.Trim(),
//                IsInternal = dto.IsInternal && isStaff,
//                AuthorUserId = GetUserId(),
//                AuthorName = GetUserName(),
//                AuthorEmail = GetUserEmail(),
//            };

//            _db.Set<BugComment>().Add(comment);

//            report.UpdatedAt = DateTime.UtcNow;

//            // Move to WaitingForInfo if staff is asking a question
//            if (isStaff && report.Status == ReportStatus.Open && !dto.IsInternal)
//                report.Status = ReportStatus.WaitingForInfo;

//            await _db.SaveChangesAsync();

//            // Notify the other party
//            if (isStaff && !dto.IsInternal && !string.IsNullOrWhiteSpace(report.ReportedByEmail))
//            {
//                await SendEmailSafe(
//                    report.ReportedByEmail,
//                    $"[Bug #{report.Id}] New reply from support",
//                    $"<p>Hi {report.ReportedByName},</p>" +
//                    $"<p>A staff member has replied to your report <strong>#{report.Id}: {report.Title}</strong>.</p>" +
//                    $"<blockquote>{dto.Body}</blockquote>" +
//                    $"<p>Please log in to view and respond.</p>");
//            }
//            else if (isOwner && !isStaff && report.AssignedToUserId.HasValue)
//            {
//                var assignee = await _db.Users.FindAsync(report.AssignedToUserId.Value);
//                if (assignee?.Email != null)
//                {
//                    await SendEmailSafe(
//                        assignee.Email,
//                        $"[Bug #{report.Id}] Reporter replied",
//                        $"<p>Hi {assignee.FullName},</p>" +
//                        $"<p>{report.ReportedByName} has replied to report <strong>#{report.Id}: {report.Title}</strong>.</p>" +
//                        $"<blockquote>{dto.Body}</blockquote>");
//                }
//            }

//            return StatusCode(201, new
//            {
//                message = "Comment added.",
//                commentId = comment.Id,
//                isInternal = comment.IsInternal
//            });
//        }

//        // ================================================================
//        // DELETE /bug-reports/{id}/comments/{commentId}
//        // Author or staff admin can delete their own comments.
//        // ================================================================
//        [HttpDelete("{id:int}/comments/{commentId:int}")]
//        public async Task<IActionResult> DeleteComment(int id, int commentId)
//        {
//            var comment = await _db.Set<BugComment>()
//                .FirstOrDefaultAsync(c => c.Id == commentId && c.BugReportId == id);

//            if (comment == null)
//                return NotFound(new { error = "Comment not found." });

//            var isAuthor = comment.AuthorUserId == GetUserId();
//            var isAdmin = string.Equals(GetUserRole(), "Admin", StringComparison.OrdinalIgnoreCase);

//            if (!isAuthor && !isAdmin)
//                return Forbid();

//            _db.Set<BugComment>().Remove(comment);
//            await _db.SaveChangesAsync();

//            return Ok(new { message = "Comment deleted." });
//        }

//        // ================================================================
//        // PATCH /bug-reports/{id}/priority
//        // Staff only
//        // ================================================================
//        [HttpPatch("{id:int}/priority")]
//        public async Task<IActionResult> UpdatePriority(int id, [FromBody] UpdateBugReportDto dto)
//        {
//            if (!IsStaff())
//                return Forbid();

//            if (!dto.Priority.HasValue)
//                return BadRequest(new { error = "Priority value required." });

//            var report = await _db.Set<BugReport>().FindAsync(id);
//            if (report == null)
//                return NotFound(new { error = "Report not found." });

//            report.Priority = dto.Priority.Value;
//            report.UpdatedAt = DateTime.UtcNow;
//            await _db.SaveChangesAsync();

//            return Ok(new { message = "Priority updated.", priority = report.Priority.ToString() });
//        }

//        // ================================================================
//        // DELETE /bug-reports/{id}
//        // Only admins or the original reporter (if still Open) can delete.
//        // ================================================================
//        [HttpDelete("{id:int}")]
//        public async Task<IActionResult> Delete(int id)
//        {
//            var report = await _db.Set<BugReport>()
//                .Include(r => r.Comments)
//                .FirstOrDefaultAsync(r => r.Id == id);

//            if (report == null)
//                return NotFound(new { error = "Report not found." });

//            var isAdmin = string.Equals(GetUserRole(), "Admin", StringComparison.OrdinalIgnoreCase);
//            var isOwner = report.ReportedByUserId == GetUserId();
//            var canDelete = isAdmin || (isOwner && report.Status == ReportStatus.Open);

//            if (!canDelete)
//                return StatusCode(403, new
//                {
//                    error = "Only admins or the original reporter (while Open) can delete a report."
//                });

//            _db.Set<BugReport>().Remove(report);
//            await _db.SaveChangesAsync();

//            _logger.LogInformation("Report #{Id} deleted by {User}", id, GetUserName());
//            return Ok(new { message = "Report deleted.", reportId = id });
//        }

//        // ================================================================
//        // GET /bug-reports/stats
//        // Staff only — overview counts for a dashboard
//        // ================================================================
//        [HttpGet("stats")]
//        public async Task<IActionResult> GetStats()
//        {
//            if (!IsStaff())
//                return Forbid();

//            var all = await _db.Set<BugReport>().ToListAsync();

//            var stats = new BugStatsDto
//            {
//                Total = all.Count,
//                Open = all.Count(r => r.Status == ReportStatus.Open),
//                InProgress = all.Count(r => r.Status == ReportStatus.InProgress),
//                Resolved = all.Count(r => r.Status == ReportStatus.Resolved),
//                Closed = all.Count(r => r.Status == ReportStatus.Closed),
//                WontFix = all.Count(r => r.Status == ReportStatus.WontFix),
//                Critical = all.Count(r => r.Priority == ReportPriority.Critical),
//                High = all.Count(r => r.Priority == ReportPriority.High),
//                ByApp = all
//                    .Where(r => !string.IsNullOrWhiteSpace(r.AppName))
//                    .GroupBy(r => r.AppName!)
//                    .ToDictionary(g => g.Key, g => g.Count()),
//                ByType = all
//                    .GroupBy(r => r.Type.ToString())
//                    .ToDictionary(g => g.Key, g => g.Count())
//            };

//            return Ok(stats);
//        }

//        // ================================================================
//        // GET /bug-reports/my
//        // Convenience — reporter's own reports (also available via GET /)
//        // ================================================================
//        [HttpGet("my")]
//        public async Task<IActionResult> GetMine()
//        {
//            var userId = GetUserId();
//            var reports = await _db.Set<BugReport>()
//                .Include(r => r.Comments)
//                .Where(r => r.ReportedByUserId == userId)
//                .OrderByDescending(r => r.UpdatedAt)
//                .Select(r => new BugReportSummaryDto
//                {
//                    Id = r.Id,
//                    Title = r.Title,
//                    Type = r.Type,
//                    Status = r.Status,
//                    Priority = r.Priority,
//                    AppName = r.AppName,
//                    ReportedByName = r.ReportedByName,
//                    AssignedToName = r.AssignedToName,
//                    CommentCount = r.Comments.Count,
//                    CreatedAt = r.CreatedAt,
//                    UpdatedAt = r.UpdatedAt
//                })
//                .ToListAsync();

//            return Ok(reports);
//        }

//        // ================================================================
//        // PRIVATE HELPERS
//        // ================================================================

//        private async Task NotifyStaffAsync(BugReport report, string subject)
//        {
//            try
//            {
//                // Fetch admin/developer emails
//                var staffEmails = await _db.Users
//                    .Where(u => u.IsApproved &&
//                                (u.Role == "Admin" || u.Role == "Developer" || u.Role == "Support"))
//                    .Select(u => u.Email)
//                    .Where(e => e != null)
//                    .ToListAsync();

//                var body =
//                    $"<p>A new {report.Type} report has been submitted.</p>" +
//                    $"<p><b>#{report.Id}:</b> {report.Title}</p>" +
//                    $"<p><b>Priority:</b> {report.Priority} | <b>App:</b> {report.AppName ?? "N/A"} | <b>By:</b> {report.ReportedByName}</p>" +
//                    $"<p><b>Description:</b><br/>{report.Description}</p>";

//                foreach (var email in staffEmails)
//                    await SendEmailSafe(email!, $"[{report.Type} #{report.Id}] {subject}", body);
//            }
//            catch (Exception ex)
//            {
//                _logger.LogWarning(ex, "Failed to notify staff for report #{Id}", report.Id);
//            }
//        }

//        private async Task NotifyReporterAsync(
//            BugReport report, ReportStatus from, ReportStatus to)
//        {
//            if (string.IsNullOrWhiteSpace(report.ReportedByEmail)) return;

//            var subject = $"[Bug #{report.Id}] Status update: {to}";
//            var body =
//                $"<p>Hi {report.ReportedByName},</p>" +
//                $"<p>Your report <strong>#{report.Id}: {report.Title}</strong> " +
//                $"has been updated from <b>{from}</b> to <b>{to}</b>.</p>";

//            if (!string.IsNullOrWhiteSpace(report.ResolutionNote))
//                body += $"<p><b>Note from team:</b><br/>{report.ResolutionNote}</p>";

//            if (to == ReportStatus.Resolved)
//                body += $"<p>Please log in to confirm the resolution and close the report, " +
//                        $"or reopen it if the issue persists.</p>";

//            await SendEmailSafe(report.ReportedByEmail, subject, body);
//        }

//        private async Task SendEmailSafe(string to, string subject, string body)
//        {
//            try
//            {
//                await _emailService.SendEmailAsync(to, subject, body);
//            }
//            catch (Exception ex)
//            {
//                _logger.LogWarning(ex, "Failed to send email to {To}", to);
//            }
//        }
//    }
//}