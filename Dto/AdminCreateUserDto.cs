namespace CentralAuthApi.Dto
{
    public class AdminCreateUserDto
    {
        public string FullName { get; set; }
        public string Email { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        // ── Role REMOVED — replaced with: ──
        public List<string> EnabledApps { get; set; } = new();
        public bool IsAdmin { get; set; } = false;
        public string? EmployeeId { get; set; }
    }
}
