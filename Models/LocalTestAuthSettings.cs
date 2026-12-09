namespace CentralAuthApi.Models
{
    /// <summary>
    /// "LocalTestAuth" section. DEVELOPMENT + LOCALHOST ONLY. Non-secret values live in
    /// appsettings.LocalTest.json (never published); the password lives in .NET User Secrets.
    /// </summary>
    public class LocalTestAuthSettings
    {
        public bool Enabled { get; set; }
        public string EmployeeCode { get; set; } = "AG00009999";
        public string FullName { get; set; } = "Local Test Admin";
        public string Email { get; set; } = "local.test.admin@localhost.invalid";

        /// <summary>From User Secrets only: dotnet user-secrets set "LocalTestAuth:Password" "..."</summary>
        public string? Password { get; set; }

        public List<string> EnabledApps { get; set; } = new();
        public string TestDataFile { get; set; } = "LocalTest/testdata.json";
    }
}
