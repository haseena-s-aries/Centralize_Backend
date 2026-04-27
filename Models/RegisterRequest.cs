namespace CentralAuthApi.Models
{
    public class RegisterRequest
    {
        public string Email { get; set; } = string.Empty;
        public string Username { get; set; } = string.Empty;
        public string FullName { get; set; } = string.Empty;
        // ── RequestedRole & Role REMOVED ──
        public string Password { get; set; } = string.Empty;
        public string? EmployeeId { get; set; } = string.Empty;
        public string? FieldName { get; set; } = string.Empty;
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
