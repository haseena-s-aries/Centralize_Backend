public class ApproveUserRequestDto
{
    // Keep Role temporarily — individual apps may still need it
    public string? Role { get; set; }

    // NEW: list of app keys to grant
    public List<string> EnabledApps { get; set; } = [];
}