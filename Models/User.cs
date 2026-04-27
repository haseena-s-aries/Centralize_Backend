using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace CentralAuthApi.Models
{
    [Table("Users")]
    public class User
    {
        [Key]
        public int Id { get; set; }

        [MaxLength(100)]
        public string? FullName { get; set; }

        [MaxLength(50)]
        public string? Username { get; set; }

        [EmailAddress, MaxLength(100)]
        public string? Email { get; set; }

        public string? PasswordHash { get; set; }

        // ── Role & RequestedRole REMOVED ──
        // Roles are now handled inside each individual app.
        // Central app only knows: IsAdmin (can manage users) or not.

        [MaxLength(100)]
        public string? EmployeeId { get; set; }

        public string? OTP { get; set; }

        public DateTime? OTPExpiration { get; set; }

        [MaxLength(100)]
        public string? FieldName { get; set; }

        public bool IsOtpVerified { get; set; } = false;

        public bool IsPasswordSet { get; set; } = false;

        public bool IsApproved { get; set; } = false;

        /// <summary>
        /// Controls access to the admin panel in the centralized app only.
        /// Has nothing to do with roles inside individual apps (Hiring, Travel, etc.)
        /// </summary>
        public bool IsAdmin { get; set; } = false;

        public virtual ICollection<UserAppAccess> AppAccesses { get; set; } = [];
    }
}
