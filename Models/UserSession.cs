using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace CentralAuthApi.Models
{
    /// <summary>
    /// One row per signed-in device. Only a hash of the refresh token is stored,
    /// never the token itself. Deleting the row (or deleting the user, via
    /// cascade) ends the session.
    /// </summary>
    [Table("UserSessions")]
    public class UserSession
    {
        [Key]
        public Guid Id { get; set; }

        public int UserId { get; set; }
        public virtual User User { get; set; } = null!;

        /// <summary>Base64(SHA-256) of the CURRENT refresh token secret.</summary>
        [MaxLength(64)]
        public string TokenHash { get; set; } = string.Empty;

        /// <summary>
        /// Hash of the token that was rotated out most recently. Kept so a
        /// retry of a lost refresh response (or a second tab racing) is not
        /// mistaken for token theft, and so real reuse of an old token can be
        /// detected once the grace window has passed.
        /// </summary>
        [MaxLength(64)]
        public string? PreviousTokenHash { get; set; }

        public DateTime CreatedAtUtc { get; set; }
        public DateTime LastUsedAtUtc { get; set; }
        public DateTime LastRotatedAtUtc { get; set; }

        /// <summary>Sliding expiry — pushed forward on every successful refresh.</summary>
        public DateTime ExpiresAtUtc { get; set; }

        /// <summary>Hard cap — the session can never outlive this, however active.</summary>
        public DateTime AbsoluteExpiresAtUtc { get; set; }

        public DateTime? RevokedAtUtc { get; set; }

        [MaxLength(50)]
        public string? RevokedReason { get; set; }

        public bool RememberMe { get; set; } = true;
        public int RotationCount { get; set; }

        /// <summary>Client-generated stable device id (one active session per device).</summary>
        [MaxLength(100)]
        public string DeviceId { get; set; } = string.Empty;

        [MaxLength(200)]
        public string? DeviceName { get; set; }

        /// <summary>web | android | ios | native</summary>
        [MaxLength(20)]
        public string Platform { get; set; } = "web";

        [MaxLength(512)]
        public string? UserAgent { get; set; }

        [MaxLength(45)]
        public string? IpAddress { get; set; }
    }
}
