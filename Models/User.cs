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
        public string? FullName { get; set; }        // ← removed [Required]

        [MaxLength(50)]
        public string? Username { get; set; }

        [EmailAddress, MaxLength(100)]
        public string? Email { get; set; }           // ← removed [Required]

        public string? PasswordHash { get; set; }    // ← removed [Required]

        public string? Role { get; set; }            // ← removed [Required]

        [MaxLength(50)]
        public string? RequestedRole { get; set; }   // ← removed = "User" default

        [MaxLength(100)]
        public string? EmployeeId { get; set; }

        public string? OTP { get; set; }             // ← changed int? to string?

        public DateTime? OTPExpiration { get; set; }

        [MaxLength(100)]
        public string? FieldName { get; set; }

        public string? RequestedApps { get; set; }

        public bool IsOtpVerified { get; set; } = false;

        public bool IsPasswordSet { get; set; } = false;

        public bool IsApproved { get; set; } = false; // ← false until admin approves

        public virtual ICollection<UserAppAccess> AppAccesses { get; set; } = [];
    }
}