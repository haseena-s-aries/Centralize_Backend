namespace CentralAuthApi.Models
{
    public class AdminRegisterRequest
    {
        public string FullName { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string Username { get; set; } = string.Empty;
        public string Role { get; set; } = "User";   // from dropdown
        public string Password { get; set; } = string.Empty;
        public string ConfirmPassword { get; set; } = string.Empty;

        // New EmployeeId
        public string? EmployeeId { get; set; } = string.Empty;


        public List<string> EnabledApps { get; set; } = [];
        public string? FieldName { get; set; } = string.Empty;
    }
}
