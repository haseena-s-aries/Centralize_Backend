namespace CentralAuthApi.Dto
{
    public class AdminUpdateUserDto
    {
        public string? FullName { get; set; }
        // ── Role REMOVED — replaced with: ──
        public List<string>? EnabledApps { get; set; }
        public bool? IsAdmin { get; set; }
        public bool? IsApproved { get; set; } = false;
    }
}
