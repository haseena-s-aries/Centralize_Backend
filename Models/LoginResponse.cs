namespace CentralAuthApi.Models
{
    public class LoginResponse
    {
        public string AccessToken { get; set; } = string.Empty;
        public string TokenType { get; set; } = "Bearer";
        public int ExpiresIn { get; set; }

        public object User { get; set; } = default!;
    }
}
