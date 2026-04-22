// Models/DevDoc.cs
using System.ComponentModel.DataAnnotations;

namespace CentralAuthApi.Models
{
    public class DevDoc
    {
        public int Id { get; set; }

        [Required]
        public string Title { get; set; } = string.Empty;

        public string? Description { get; set; }

        [Required]
        public string Category { get; set; } = string.Empty;

        // Comma-separated tags e.g. "auth,jwt,otp"
        public string? Tags { get; set; }

        // "pdf" or "markdown"
        [Required]
        public string FileType { get; set; } = string.Empty;

        // Stored file name on disk
        [Required]
        public string StoredFileName { get; set; } = string.Empty;

        // Original file name shown to users
        [Required]
        public string OriginalFileName { get; set; } = string.Empty;

        // File size in bytes
        public long FileSizeBytes { get; set; }

        // Uploader info (from JWT)
        [Required]
        public string UploaderEmail { get; set; } = string.Empty;

        public string? UploaderName { get; set; }

        public int UploaderId { get; set; }

        public DateTime UploadedAt { get; set; } = DateTime.UtcNow;
    }
}