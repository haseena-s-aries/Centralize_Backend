using CentralAuthApi.Data;
using CentralAuthApi.Models;
// add this:
using BCrypt.Net;

namespace CentralAuthApi.Services
{
    public class UserService
    {   


        private readonly AuthDbContext _db;
        private static readonly Random _rng = new Random();

        public UserService(AuthDbContext db)
        {
            _db = db;
        }

        // inside UserService



        public string GenerateNumericOtp(int length)  // ← return type is string
        {
            var random = new Random();
            int min = (int)Math.Pow(10, length - 1);
            int max = (int)Math.Pow(10, length) - 1;
            return random.Next(min, max).ToString();  // ← .ToString() here
        }
        public void SaveOtpForUser(User user, string otp, TimeSpan lifetime)  // ← string
        {
            user.OTP = otp;
            user.OTPExpiration = DateTime.UtcNow.Add(lifetime);
            user.IsOtpVerified = false;
            _db.SaveChanges();
        }

        public bool VerifyUserOtp(User user, string otp)
        {
            if (user == null || user.OTP == null || user.OTPExpiration == null)
                return false;

            // Check expiry
            if (DateTime.UtcNow > user.OTPExpiration.Value)
                return false;

            // Compare as strings directly — no int.TryParse needed
            if (user.OTP != otp.Trim())              // ← string compare
                return false;

            user.IsOtpVerified = true;
            user.OTP = null;
            user.OTPExpiration = null;

            _db.SaveChanges();
            return true;
        }
        public User? FindByIdentifier(string identifier)
        {
            if (string.IsNullOrWhiteSpace(identifier))
            {
                Console.WriteLine("[UserService] Identifier is empty");
                return null;
            }

            var norm = identifier.Trim().ToLower();

            // 🔍 Identify if the input is email / username / employeeId
            Console.WriteLine($"[UserService] Login attempt using identifier = {identifier}");

            var user = _db.Users.FirstOrDefault(u =>
                (u.Email != null && u.Email.Trim().ToLower() == norm) ||
                (u.Username != null && u.Username.Trim().ToLower() == norm) ||
                (u.EmployeeId != null && u.EmployeeId.Trim().ToLower() == norm)  // ✅ New support
            );

            if (user == null)
                Console.WriteLine($"[UserService] No user found for identifier={norm}");
            else
                Console.WriteLine($"[UserService] User found → Email={user.Email}, Username={user.Username}, EmployeeId={user.EmployeeId}, Role={user.Role}");

            return user;
        }




        public bool VerifyPassword(User user, string password)
        {
            if (string.IsNullOrWhiteSpace(user.PasswordHash))
            {
                Console.WriteLine("[UserService] User has empty password hash");
                return false;
            }

            bool ok;

            try
            {
                ok = BCrypt.Net.BCrypt.Verify(password, user.PasswordHash);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[UserService] Error verifying password: {ex.Message}");
                ok = false;
            }

            Console.WriteLine($"[UserService] Password match: {ok}");
            return ok;
        }


        public bool EmailExists(string email)
        {
            if (string.IsNullOrWhiteSpace(email)) return false;
            var norm = email.Trim().ToLower();
            return _db.Users.Any(u =>
                u.Email != null &&
                u.Email.Trim().ToLower() == norm
            );
        }

        public bool UsernameExists(string username)
        {
            if (string.IsNullOrWhiteSpace(username)) return false;
            var norm = username.Trim().ToLower();
            return _db.Users.Any(u =>
                u.Username != null &&
                u.Username.Trim().ToLower() == norm
            );
        }

        // CentralAuthApi/Services/UserService.cs (modified parts)
        public User CreateUser(RegisterRequest req)
        {
            // server-side whitelist for requested roles
            var requested = (req.RequestedRole ?? "User").Trim();

            if (!RoleService.AllowedRoles.Contains(requested, StringComparer.OrdinalIgnoreCase))
            {
                requested = "User";
            }

            var passwordHash = BCrypt.Net.BCrypt.HashPassword(req.Password);

            var user = new User
            {
                Email = req.Email.Trim(),
                Username = req.Username.Trim(),
                FullName = req.FullName.Trim(),
                PasswordHash = passwordHash,
                FieldName=req.FieldName.Trim(),

                // actual effective role – safe default
                Role = "User",

                // what they are asking for
                RequestedRole = requested,

                EmployeeId = string.IsNullOrWhiteSpace(req.EmployeeId)
    ? null
    : req.EmployeeId.Trim().ToLower(),    // normalize for login matching


                IsOtpVerified = false,
                IsApproved = false,  // must be approved by Manager/Admin
            };

            _db.Users.Add(user);
            _db.SaveChanges();

            // logging (use ILogger in production)
            Console.WriteLine($"[UserService] New user created: {user.Email} requested={user.RequestedRole} employeeId={user.EmployeeId}");
            return user;
        }

        public bool EmployeeIdExists(string empId)
        {
            if (string.IsNullOrWhiteSpace(empId)) return false;
            var norm = empId.Trim().ToLower();
            return _db.Users.Any(u =>
                u.EmployeeId != null &&
                u.EmployeeId.Trim().ToLower() == norm
            );
        }

    }
}
