using CentralAuthApi.Models;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace CentralAuthApi.Services
{
    public class JwtTokenService
    {
        private readonly JwtSettings _settings;

        public JwtTokenService(IOptions<JwtSettings> settings)
        {
            _settings = settings.Value;
        }

        public string GenerateToken(User user, List<UserAppAccess> appAccesses, Guid? sessionId = null,
            IEnumerable<Claim>? extraClaims = null)
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_settings.Key));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var now = DateTime.UtcNow;

            // Always read from DB — never hardcode
            var enabledApps = appAccesses
                .Where(a => a.IsEnabled)
                .Select(a => a.AppKey)
                .ToList();

            var claims = new List<Claim>
{
    new Claim(JwtRegisteredClaimNames.Sub,  user.Id.ToString()),
    new Claim("nameid",                     user.Id.ToString()),      // ADD
    new Claim("email",                      user.Email    ?? ""),
    new Claim("username",                   user.Username ?? ""),     // ADD
    new Claim("name",                       user.FullName ?? ""),
    new Claim("is_admin",                   user.IsAdmin.ToString().ToLower()),
    new Claim(JwtRegisteredClaimNames.Iat,
              new DateTimeOffset(now).ToUnixTimeSeconds().ToString(),
              ClaimValueTypes.Integer64),
    new Claim("enabled_apps",               string.Join(",", enabledApps)),
};

            // Lets the API tell which device session a request belongs to.
            if (sessionId.HasValue)
                claims.Add(new Claim("sid", sessionId.Value.ToString("N")));

            if (extraClaims != null) claims.AddRange(extraClaims);

            var token = new JwtSecurityToken(
                issuer: _settings.Issuer,
                audience: _settings.Audience,
                claims: claims,
                notBefore: now,
                expires: now.AddMinutes(_settings.ExpiryMinutes),
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
