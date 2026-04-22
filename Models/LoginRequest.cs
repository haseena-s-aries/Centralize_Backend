// Models/LoginRequest.cs
namespace CentralAuthApi.Models
{
    public class LoginRequest
    {
        public string Email { get; set; } = string.Empty;  // will hold email OR username
        public string Password { get; set; } = string.Empty;
        public string? ReturnUrl { get; set; }
    }
}
