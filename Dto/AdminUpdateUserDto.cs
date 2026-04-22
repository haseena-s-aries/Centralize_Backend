namespace CentralAuthApi.Dto
{
    public class AdminUpdateUserDto
    {

        public string? FullName { get; set; }
        public string? Role { get; set; }
        public bool? IsApproved { get; set; } = false;
    }
}
