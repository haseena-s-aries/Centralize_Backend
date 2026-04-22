using CentralAuthApi.Models;
using System.ComponentModel.DataAnnotations;

namespace CentralAuthApi.Dto
{
    // ── Submit / Create ──────────────────────────────────────────────────────
    public class CreateBugReportDto
    {
        [Required, MaxLength(200)]
        public string Title { get; set; } = "";

        [Required]
        public string Description { get; set; } = "";

        public ReportType Type { get; set; } = ReportType.Bug;
        public ReportPriority Priority { get; set; } = ReportPriority.Medium;

        [MaxLength(100)]
        public string? AppName { get; set; }

        [MaxLength(300)]
        public string? Location { get; set; }

        public string? StepsToReproduce { get; set; }
    }

    // ── Update (admin / dev) ─────────────────────────────────────────────────
    public class UpdateBugReportDto
    {
        public ReportStatus? Status { get; set; }
        public ReportPriority? Priority { get; set; }
        public int? AssignedToUserId { get; set; }
        public string? ResolutionNote { get; set; }
    }

    // ── Assign ───────────────────────────────────────────────────────────────
    public class AssignBugReportDto
    {
        [Required]
        public int AssignedToUserId { get; set; }
    }

    // ── Status change ────────────────────────────────────────────────────────
    public class ChangeStatusDto
    {
        [Required]
        public ReportStatus Status { get; set; }

        /// <summary>Required when Status = Resolved or WontFix.</summary>
        public string? Note { get; set; }
    }

    // ── Comment ──────────────────────────────────────────────────────────────
    public class AddCommentDto
    {
        [Required]
        public string Body { get; set; } = "";

        /// <summary>Staff-only internal note (hidden from reporter).</summary>
        public bool IsInternal { get; set; } = false;
    }

    // ── Response shapes ──────────────────────────────────────────────────────
    public class BugReportSummaryDto
    {
        public int Id { get; set; }
        public string Title { get; set; } = "";
        public ReportType Type { get; set; }
        public ReportStatus Status { get; set; }
        public ReportPriority Priority { get; set; }
        public string? AppName { get; set; }
        public string ReportedByName { get; set; } = "";
        public string? AssignedToName { get; set; }
        public int CommentCount { get; set; }
        public DateTime CreatedAt { get; set; }
        public DateTime UpdatedAt { get; set; }
    }

    public class BugReportDetailDto : BugReportSummaryDto
    {
        public string Description { get; set; } = "";
        public string? Location { get; set; }
        public string? StepsToReproduce { get; set; }
        public string? ResolutionNote { get; set; }
        public DateTime? ResolvedAt { get; set; }
        public DateTime? ClosedAt { get; set; }
        public List<BugCommentDto> Comments { get; set; } = new();
    }

    public class BugCommentDto
    {
        public int Id { get; set; }
        public string Body { get; set; } = "";
        public string AuthorName { get; set; } = "";
        public bool IsInternal { get; set; }
        public DateTime CreatedAt { get; set; }
    }

    public class BugStatsDto
    {
        public int Total { get; set; }
        public int Open { get; set; }
        public int InProgress { get; set; }
        public int Resolved { get; set; }
        public int Closed { get; set; }
        public int WontFix { get; set; }
        public int Critical { get; set; }
        public int High { get; set; }
        public Dictionary<string, int> ByApp { get; set; } = new();
        public Dictionary<string, int> ByType { get; set; } = new();
    }
}