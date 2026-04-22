using System.ComponentModel.DataAnnotations;

namespace CentralAuthApi.Models
{
    public enum ReportType
    {
        Bug,
        Query,
        Suggestion,
        FeatureRequest,
        Complaint
    }

    public enum ReportStatus
    {
        Open,
        InProgress,
        WaitingForInfo,
        Resolved,
        WontFix,
        Closed
    }

    public enum ReportPriority
    {
        Low,
        Medium,
        High,
        Critical
    }

    public class BugReport
    {
        public int Id { get; set; }

        [Required, MaxLength(200)]
        public string Title { get; set; } = "";

        [Required]
        public string Description { get; set; } = "";

        public ReportType Type { get; set; } = ReportType.Bug;
        public ReportStatus Status { get; set; } = ReportStatus.Open;
        public ReportPriority Priority { get; set; } = ReportPriority.Medium;

        /// <summary>Which internal or external app this relates to.</summary>
        [MaxLength(100)]
        public string? AppName { get; set; }

        /// <summary>Optional URL / screen name where the issue was observed.</summary>
        [MaxLength(300)]
        public string? Location { get; set; }

        /// <summary>Steps to reproduce (for bugs).</summary>
        public string? StepsToReproduce { get; set; }

        // ── Submitter ─────────────────────────────────────────────────────
        public int ReportedByUserId { get; set; }
        public string ReportedByName { get; set; } = "";
        public string? ReportedByEmail { get; set; }

        // ── Assignee (developer / support) ───────────────────────────────
        public int? AssignedToUserId { get; set; }
        public string? AssignedToName { get; set; }

        // ── Timestamps ───────────────────────────────────────────────────
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
        public DateTime? ResolvedAt { get; set; }
        public DateTime? ClosedAt { get; set; }

        /// <summary>Developer's resolution note shown to reporter.</summary>
        public string? ResolutionNote { get; set; }

        // ── Navigation ───────────────────────────────────────────────────
        public ICollection<BugComment> Comments { get; set; } = new List<BugComment>();
        public ICollection<BugAttachment> Attachments { get; set; } = new List<BugAttachment>();
    }

    public class BugComment
    {
        public int Id { get; set; }
        public int BugReportId { get; set; }

        [Required]
        public string Body { get; set; } = "";

        public int AuthorUserId { get; set; }
        public string AuthorName { get; set; } = "";
        public string? AuthorEmail { get; set; }

        /// <summary>True = visible only to internal staff (devs/admins).</summary>
        public bool IsInternal { get; set; } = false;

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public BugReport? BugReport { get; set; }
    }

    /// <summary>Optional attachments (screenshots, logs).</summary>
    public class BugAttachment
    {
        public int Id { get; set; }
        public int BugReportId { get; set; }

        [MaxLength(300)]
        public string FileName { get; set; } = "";

        [MaxLength(500)]
        public string StoragePath { get; set; } = "";

        [MaxLength(100)]
        public string? ContentType { get; set; }

        public long FileSizeBytes { get; set; }
        public DateTime UploadedAt { get; set; } = DateTime.UtcNow;

        public BugReport? BugReport { get; set; }
    }
}