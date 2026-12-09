using System.ComponentModel.DataAnnotations;

namespace CentralAuthApi.Models
{
    /// <summary>A domain/URL belonging to one of the company's software applications.</summary>
    public class SoftwareDomain
    {
        public int Id { get; set; }

        [Required, MaxLength(150)]
        public string SoftwareName { get; set; } = string.Empty;

        /// <summary>Normalised absolute http(s) URL.</summary>
        [Required, MaxLength(450)]
        public string DomainUrl { get; set; } = string.Empty;

        /// <summary>Stored status: "Active" or "Inactive". Expired / Expiring Soon are derived from ExpiryDate.</summary>
        [Required, MaxLength(20)]
        public string Status { get; set; } = "Active";

        public DateTime? ExpiryDate { get; set; }

        public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
        public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
        public int? UpdatedByUserId { get; set; }
    }

    public class SoftwareDomainDto
    {
        public string? SoftwareName { get; set; }
        public string? DomainUrl { get; set; }
        public string? Status { get; set; }
        public DateTime? ExpiryDate { get; set; }
    }
}
