namespace CentralAuthApi.Dto
{
    public class ApproveUserRequestDto
    {
        public List<string> EnabledApps { get; set; } = new();
        public bool IsAdmin { get; set; } = false;
    }
}
