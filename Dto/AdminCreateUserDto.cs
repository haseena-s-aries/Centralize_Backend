namespace CentralAuthApi.Dto
{
    public class AdminCreateUserDto
    {


        public string FullName { get; set; }
        public string Email { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public string Role { get; set; }
        public string? EmployeeId { get; set; }
    }
}
