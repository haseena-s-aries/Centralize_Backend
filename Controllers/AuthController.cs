using CentralAuthApi.Data;
using CentralAuthApi.Dto;
using CentralAuthApi.Models;
using CentralAuthApi.Service;
using CentralAuthApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace CentralAuthApi.Controllers
{
    [ApiController]
    [Route("auth")]
    public class AuthController : ControllerBase
    {
        private readonly UserService _userService;
        private readonly AuthDbContext _db;
        private readonly JwtTokenService _tokenService;
        private readonly IEmailService _emailService;
        private readonly ILogger<AuthController> _logger;
        private readonly IConfiguration _config;
        private readonly TimeSpan _otpLifetime = TimeSpan.FromMinutes(10);
        private readonly TimeSpan _otpResendGuard = TimeSpan.FromMinutes(1);

        public AuthController(
            UserService userService,
            JwtTokenService tokenService,
            AuthDbContext db,
            IEmailService emailService,
            ILogger<AuthController> logger, IConfiguration config)
        {
            _userService = userService;
            _tokenService = tokenService;
            _db = db;
            _emailService = emailService;
            _logger = logger;
            _config = config;
        }

        // ================================================================
        // LOGIN  (normal user OR employee code)
        // ================================================================
        [HttpPost("login")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> Login([FromBody] LoginRequest request)
        {
            if (string.IsNullOrWhiteSpace(request?.Email) || string.IsNullOrWhiteSpace(request?.Password))
                return BadRequest(new { error = "Identifier and password are required." });

            var identifier = request.Email.Trim();

            try
            {
                // ── Check if identifier matches an employee code in master ────
                var empMaster = await _db.EmployeeMasters
                    .FirstOrDefaultAsync(e => e.EmployeeCode != null &&
                                              e.EmployeeCode.ToLower() == identifier.ToLower());

                if (empMaster != null)
                    return await HandleEmployeeCodeLogin(empMaster, request.Password, request.ReturnUrl);

                // ── Normal username / email login ────────────────────────────
                var user = _userService.FindByIdentifier(identifier);
                if (user == null)
                    return Unauthorized(new { error = "Invalid credentials." });

                if (!_userService.VerifyPassword(user, request.Password))
                    return Unauthorized(new { error = "Invalid credentials." });

                if (!user.IsApproved)
                    return StatusCode(403, new { error = "Account not yet approved." });

                // ── Step 1: Load app accesses ─────────────────────────────────
                List<UserAppAccess> accesses;
                try
                {
                    accesses = await _db.UserAppAccesses
                        .Where(x => x.UserId == user.Id)
                        .ToListAsync();

                    _logger.LogInformation(
                        "Loaded {Count} app accesses for user {Email}",
                        accesses.Count, user.Email);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to load UserAppAccesses for user {Email}", user.Email);
                    return StatusCode(500, new
                    {
                        error = "Failed to load app accesses.",
                        detail = ex.Message,
                        inner = ex.InnerException?.Message,
                        inner2 = ex.InnerException?.InnerException?.Message,
                        step = "LoadAppAccesses",
                        userId = user.Id,
                        email = user.Email,
                    });
                }

                // ── Step 2: Generate token ────────────────────────────────────
                string token;
                try
                {
                    token = _tokenService.GenerateToken(user, accesses);
                    _logger.LogInformation("Token generated for user {Email}", user.Email);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to generate token for user {Email}", user.Email);
                    return StatusCode(500, new
                    {
                        error = "Failed to generate token.",
                        detail = ex.Message,
                        inner = ex.InnerException?.Message,
                        inner2 = ex.InnerException?.InnerException?.Message,
                        step = "GenerateToken",
                        userId = user.Id,
                        email = user.Email,
                        accessCount = accesses.Count,
                    });
                }

                // ── Step 3: Return response ───────────────────────────────────
                if (!string.IsNullOrWhiteSpace(request.ReturnUrl))
                {
                    var safeToken = Uri.EscapeDataString(token);
                    return Ok(new { token, redirect = $"{request.ReturnUrl}?token={safeToken}" });
                }

                return Ok(new { token });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unhandled exception in Login for identifier {Id}", identifier);
                return StatusCode(500, new
                {
                    error = "Unexpected error during login.",
                    detail = ex.Message,
                    inner = ex.InnerException?.Message,
                    inner2 = ex.InnerException?.InnerException?.Message,
                    inner3 = ex.InnerException?.InnerException?.InnerException?.Message,
                    step = "Unknown",
                    stackTrace = ex.StackTrace,
                });
            }
        }
        // ================================================================
        // EMPLOYEE CODE LOGIN — private helper                            
        // ================================================================
        private async Task<IActionResult> HandleEmployeeCodeLogin(
            EmployeeMaster master, string password, string? returnUrl)
        {
            // ── Guard: block Inactive employees immediately ───────────────
            var normalizedStatus = master.Status?.Trim().ToLower();
            if (normalizedStatus != "active")
                return StatusCode(403, new { error = "Your account is inactive. Please contact HR." });

            // ── Check if User account already exists for this employee ────
            var existingUser = await _db.Users
                .FirstOrDefaultAsync(u => u.EmployeeId != null &&
                                          u.EmployeeId.ToLower() == master.EmployeeCode!.ToLower());

            // ── CASE A: First time — auto-create user ─────────────────────
            if (existingUser == null)
            {
                var newUser = new User
                {
                    FullName = master.FullName ?? "Employee",
                    Email = master.Email,
                    Username = master.EmployeeCode,
                    EmployeeId = master.EmployeeCode,
                    Role = "User",
                    RequestedRole = "User",
                    IsApproved = false,
                    IsPasswordSet = false,
                    PasswordHash = null,
                };

                try
                {
                    _db.Users.Add(newUser);
                    await _db.SaveChangesAsync();

                }
                catch (Exception ex)
                {

                    return StatusCode(500, new { error = "Failed to create account.", detail = ex.Message });
                }
                // ── No email in master → ask them to provide it ──────────
                if (string.IsNullOrWhiteSpace(master.Email))
                {
                    return StatusCode(202, new
                    {
                        requiresEmail = true,
                        employeeCode = master.EmployeeCode,
                        message = "Account created. Please provide your email to receive a password setup OTP."
                    });
                }

                // ── Has email → send OTP immediately ─────────────────────
                await SendSetPasswordEmail(newUser);
                return StatusCode(202, new
                {
                    requiresEmail = false,
                    email = master.Email,   // ← ADD email here
                    message = "Account created. Please check your email..."
                });
            }

            // ── CASE B: Exists but no email yet — still needs email ───────
            if (string.IsNullOrWhiteSpace(existingUser.Email) && !existingUser.IsPasswordSet)
            {
                return StatusCode(202, new
                {
                    requiresEmail = true,
                    employeeCode = master.EmployeeCode,
                    message = "Please provide your email to receive a password setup OTP."
                });
            }

            // ── CASE C: Password not yet set — resend OTP email ──────────
            if (!existingUser.IsPasswordSet)
            {
                await SendSetPasswordEmail(existingUser);
                return StatusCode(403, new
                {
                    message = "Password not set yet. A new setup OTP has been sent to your email.",  // ← FIXED
                    email = existingUser.Email   // ← Flutter uses this to navigate to OTP flow
                });
            }

            // ── CASE D: Pending admin approval ────────────────────────────
            if (!existingUser.IsApproved)
                return StatusCode(403, new { error = "Account is pending admin approval." });

            // ── CASE E: All good — verify password & issue JWT ────────────
            if (!_userService.VerifyPassword(existingUser, password))
                return Unauthorized(new { error = "Invalid credentials." });

            var accesses = await _db.UserAppAccesses.Where(x => x.UserId == existingUser.Id).ToListAsync();
            var token = _tokenService.GenerateToken(existingUser, accesses);

            if (!string.IsNullOrWhiteSpace(returnUrl))
            {
                var safeToken = Uri.EscapeDataString(token);
                return Ok(new { token, redirect = $"{returnUrl}?token={safeToken}" });
            }

            return Ok(new { token });
        }

        // ================================================================
        // SUBMIT EMAIL  (for employees who had no email in master data)
        // Called after login returns requiresEmail = true
        // POST /auth/submit-email
        // Body: { "employeeCode": "AG00001001", "email": "john@example.com" }
        // ================================================================

        [HttpPost("submit-email")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> SubmitEmail([FromBody] SubmitEmailRequest req)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(req?.EmployeeCode) || string.IsNullOrWhiteSpace(req?.Email))
                    return BadRequest(new { error = "Employee code and email are required." });

                var empCode = req.EmployeeCode.Trim();
                var email = req.Email.Trim().ToLowerInvariant();

                if (!email.Contains('@') || !email.Contains('.'))
                    return BadRequest(new { error = "Invalid email format." });

                // ── STEP 1

                var user = await _db.Users
                    .FirstOrDefaultAsync(u => u.EmployeeId != null &&
                                              u.EmployeeId.ToLower() == empCode.ToLower());


                if (user == null)
                    return BadRequest(new { error = "Employee account not found. Please login first." });

                if (user.IsPasswordSet)
                    return BadRequest(new { error = "Password already set. Please login normally." });

                // ── STEP 2

                var emailTaken = await _db.Users
                    .AnyAsync(u => u.Email != null &&
                                   u.Email.ToLower() == email &&
                                   u.Id != user.Id);


                if (emailTaken)
                    return BadRequest(new { error = "This email is already associated with another account." });

                // ── STEP 3

                user.Email = email;
                await _db.SaveChangesAsync();


                // ── STEP 4

                var master = await _db.EmployeeMasters
                    .FirstOrDefaultAsync(e => e.EmployeeCode != null &&
                                              e.EmployeeCode.ToLower() == empCode.ToLower());


                if (master != null)
                {
                    master.Email = email;
                    await _db.SaveChangesAsync();

                }

                // ── STEP 5

                await SendSetPasswordEmail(user);


                return Ok(new
                {
                    message = "OTP sent to your email."
                });
            }
            catch (Exception ex)
            {

                return StatusCode(500, new
                {
                    error = ex.Message,
                    inner = ex.InnerException?.Message,
                    inner2 = ex.InnerException?.InnerException?.Message
                });
            }
        }
        // ================================================================
        // FORGOT PASSWORD → SEND OTP
        // ================================================================

        // POST /auth/forgot-password-by-code
        [HttpPost("forgot-password-by-code")]
        public async Task<IActionResult> ForgotPasswordByCode(
            [FromBody] ForgotByCodeRequest req)
        {
            if (string.IsNullOrWhiteSpace(req.EmployeeCode) ||
                string.IsNullOrWhiteSpace(req.Email))
                return BadRequest(new { error = "Employee code and email are required." });

            var code = req.EmployeeCode.Trim();
            var email = req.Email.Trim().ToLower();

            // ── Step 1: Find in EmployeeMaster by code ─────────────────
            var master = await _db.EmployeeMasters
                .FirstOrDefaultAsync(e => e.EmployeeCode != null &&
                                          e.EmployeeCode.ToLower() == code.ToLower());

            if (master == null)
                return BadRequest(new { error = "Employee code not found." });

            if (master.Status?.Trim().ToLower() != "active")
                return BadRequest(new { error = "Your account is inactive." });

            // ── Step 2: Check email not already taken by someone else ──
            var emailTaken = await _db.Users.AnyAsync(u =>
                u.Email != null &&
                u.Email.ToLower() == email &&
                u.EmployeeId != null &&
                u.EmployeeId.ToLower() != code.ToLower());

            if (emailTaken)
                return BadRequest(new { error = "This email is already linked to another account." });

            // ── Step 3: Save email to EmployeeMaster ───────────────────
            master.Email = email;
            await _db.SaveChangesAsync();

            // ── Step 4: Find or create User ────────────────────────────
            var user = await _db.Users.FirstOrDefaultAsync(u =>
                u.EmployeeId != null &&
                u.EmployeeId.ToLower() == code.ToLower());

            if (user == null)
            {
                user = new User
                {
                    FullName = master.FullName ?? "Employee",
                    Email = email,
                    Username = master.EmployeeCode,
                    EmployeeId = master.EmployeeCode,
                    Role = "User",
                    RequestedRole = "User",
                    IsApproved = false,
                    IsPasswordSet = false,
                    PasswordHash = null,
                };
                _db.Users.Add(user);
                await _db.SaveChangesAsync();
            }
            else
            {
                // Update email on existing user
                user.Email = email;
                await _db.SaveChangesAsync();
            }

            // ── Step 5: Send OTP ───────────────────────────────────────
            var sent = await SendSetPasswordEmail(user);
            if (!sent)
                return StatusCode(500, new { error = "Failed to send OTP. Please try again." });

            return Ok(new { message = "OTP sent to your email." });
        }

        public class ForgotByCodeRequest
        {
            public string EmployeeCode { get; set; } = "";
            public string Email { get; set; } = "";
        }
        [HttpPost("forgot-password")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequest req)
        {
            if (string.IsNullOrWhiteSpace(req?.Email))
                return BadRequest(new { error = "Email is required." });

            var email = req.Email.Trim().ToLowerInvariant();

            var user = await _db.Users
                .FirstOrDefaultAsync(u => u.Email != null && u.Email.ToLower() == email);

            // ── User not found in Users table ─────────────────────────────────────
            if (user == null)
            {
                // Check EmployeeMaster by email
                var master = await _db.EmployeeMasters
                    .FirstOrDefaultAsync(e => e.Email != null &&
                                              e.Email.ToLower() == email);

                if (master == null)
                    // Unknown email — silent (no info leak)
                    return Ok(new { message = "If the email exists, an OTP has been sent." });

                // ── Auto-create User from EmployeeMaster ──────────────────────────
                var newUser = new User
                {
                    FullName = master.FullName ?? "Employee",
                    Email = master.Email,
                    Username = master.EmployeeCode,
                    EmployeeId = master.EmployeeCode,
                    Role = "User",
                    RequestedRole = "User",
                    IsApproved = false,
                    IsPasswordSet = false,
                    PasswordHash = null,
                };

                try
                {
                    _db.Users.Add(newUser);
                    await _db.SaveChangesAsync();
                    _logger.LogInformation(
                        "Auto-created User for employee {Code} via forgot-password",
                        master.EmployeeCode);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex,
                        "Failed to auto-create user for employee {Code}", master.EmployeeCode);
                    return Ok(new { message = "If the email exists, an OTP has been sent." });
                }

                // Send OTP — newUser has no prior OTPExpiration so guard won't block
                var sent = await SendSetPasswordEmail(newUser);
                _logger.LogInformation(
                    "SendSetPasswordEmail for new user {Email} returned {Sent}", email, sent);

                return Ok(new { message = "If the email exists, an OTP has been sent." });
            }

            // ── User exists — check resend guard ──────────────────────────────────
            if (user.OTPExpiration.HasValue)
            {
                var now = DateTime.UtcNow;
                var otpExpiry = user.OTPExpiration.Value;
                var otpIssuedAt = otpExpiry - _otpLifetime;
                var resendAllowedAt = otpIssuedAt + _otpResendGuard;

                if (otpExpiry > now && resendAllowedAt > now)
                    return BadRequest(new
                    {
                        error = "An OTP was recently sent. Please wait before requesting another."
                    });
            }

            // ── Send correct OTP type based on account state ──────────────────────
            if (!user.IsPasswordSet)
            {
                // First-time setup — use set-password OTP email
                var sent = await SendSetPasswordEmail(user);
                if (!sent)
                    return StatusCode(500, new { error = "Failed to send OTP. Please try again." });
            }
            else
            {
                // Normal forgot-password reset
                var otp = _userService.GenerateNumericOtp(6);
                _userService.SaveOtpForUser(user, otp, _otpLifetime);

                var subject = "Your password reset OTP";
                var body =
                    $"<p>Your OTP is <strong>{otp}</strong>.</p>" +
                    $"<p>It is valid for {_otpLifetime.TotalMinutes} minutes.</p>";

                try
                {
                    await _emailService.SendEmailAsync(user.Email!, subject, body);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to send OTP email to {Email}", user.Email);
                }
            }

            return Ok(new { message = "If the email exists, an OTP has been sent." });
        }

        // ================================================================
        // VERIFY OTP
        // ================================================================
        [HttpPost("verify-otp")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> VerifyOtp([FromBody] VerifyOtpRequest req)
        {
            if (string.IsNullOrWhiteSpace(req?.Email) || string.IsNullOrWhiteSpace(req?.Otp))
                return BadRequest(new { error = "Email and OTP are required." });

            var email = req.Email.Trim().ToLowerInvariant();
            var user = await _db.Users
                .FirstOrDefaultAsync(u => u.Email != null && u.Email.Trim().ToLower() == email);

            if (user == null)
                return BadRequest(new { error = "Invalid OTP or email." });

            if (!_userService.VerifyUserOtp(user, req.Otp))
                return BadRequest(new { error = "Invalid or expired OTP." });

            user.IsOtpVerified = true;
            await _db.SaveChangesAsync();

            return Ok(new { message = "OTP verified." });
        }

        // ================================================================
        // RESET PASSWORD — handles both forgot-password & first-time set
        // ================================================================
        [HttpPost("reset-password")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordRequest req)
        {
            if (string.IsNullOrWhiteSpace(req?.Email) ||
                string.IsNullOrWhiteSpace(req?.NewPassword) ||
                string.IsNullOrWhiteSpace(req?.ConfirmPassword))
                return BadRequest(new { error = "All fields are required." });

            if (req.NewPassword != req.ConfirmPassword)
                return BadRequest(new { error = "Passwords do not match." });

            var email = req.Email.Trim().ToLowerInvariant();
            var user = await _db.Users
                .FirstOrDefaultAsync(u => u.Email != null && u.Email.Trim().ToLower() == email);

            if (user == null)
                return BadRequest(new { error = "Invalid request." });

            if (!user.IsOtpVerified)
                return BadRequest(new { error = "OTP not verified." });

            user.PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.NewPassword);
            user.IsPasswordSet = true;


            user.OTP = null;
            user.OTPExpiration = null;
            user.IsOtpVerified = false;

            await _db.SaveChangesAsync();

            return Ok(new { message = "Password updated successfully." });
        }

        // ================================================================
        // REGISTER
        // ================================================================
        [HttpPost("register")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> Register([FromBody] RegisterRequest request)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            if (request.Password != request.ConfirmPassword)
                return BadRequest(new { error = "Passwords do not match." });

            if (_userService.EmailExists(request.Email))
                return BadRequest(new { error = "Email already registered." });

            if (_userService.UsernameExists(request.Username))
                return BadRequest(new { error = "Username already taken." });

            // ── NEW CHECK 1: EmployeeId already linked to an existing User ────────
            if (!string.IsNullOrWhiteSpace(request.EmployeeId))
            {
                var empIdTaken = await _db.Users.AnyAsync(u =>
                    u.EmployeeId != null &&
                    u.EmployeeId.ToLower() == request.EmployeeId.Trim().ToLower());

                if (empIdTaken)
                    return BadRequest(new
                    {
                        error = "This Employee ID is already linked to an existing account. Please log in using your employee code."
                    });

                // ── NEW CHECK 2: EmployeeId exists in EmployeeMaster ─────────────
                var existsInMaster = await _db.EmployeeMasters.AnyAsync(e =>
                    e.EmployeeCode != null &&
                    e.EmployeeCode.ToLower() == request.EmployeeId.Trim().ToLower());

                if (existsInMaster)
                    return BadRequest(new
                    {
                        error = "This Employee ID belongs to an existing employee. Use your employee code on the login page instead of registering."
                    });
            }

            // ... rest unchanged
            var requested = (request.RequestedRole ?? "User").Trim();
            if (!RoleService.AllowedRoles.Contains(requested, StringComparer.OrdinalIgnoreCase))
                requested = "User";

            request.RequestedRole = requested;
            var user = _userService.CreateUser(request);

            return Ok(new
            {
                message = "Registration submitted. Waiting for approval.",
                userId = user.Id,
                requestedRole = user.RequestedRole
            });
        }

        // ================================================================
        // ADMIN — PENDING USERS
        // ================================================================

        [HttpGet("pending-users")]
        public IActionResult GetPendingUsers()
        {
            var pending = _db.Users
                .Where(u => !u.IsApproved)
                .Select(u => new
                {
                    u.Id,
                    u.FullName,
                    u.Email,
                    u.Username,
                    u.RequestedRole,
                    u.Role,
                    u.IsApproved,
                    u.EmployeeId,
                    u.IsPasswordSet,
                    u.RequestedApps, // NEW
                })
                .ToList();

            return Ok(pending);
        }
        // ================================================================
        // ADMIN — APPROVE USER
        // ================================================================

        [HttpPost("users/{id:int}/approve")]
        public async Task<IActionResult> ApproveUser(int id, [FromBody] ApproveUserRequestDto req)
        {
            _logger.LogInformation("ApproveUser called for ID={Id}", id);

            var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id);
            if (user == null)
                return NotFound(new { error = "User not found." });

            if (user.IsApproved)
                return BadRequest(new { error = "User already approved." });

            var roleToAssign = string.IsNullOrWhiteSpace(req?.Role)
                ? user.RequestedRole
                : req.Role.Trim();

            if (!RoleService.AllowedRoles.Contains(roleToAssign, StringComparer.OrdinalIgnoreCase))
                return BadRequest(new { error = "Invalid role." });

            user.IsApproved = true;
            user.Role = roleToAssign;
            user.RequestedRole = roleToAssign;

            // NEW: remove any existing app access rows and recreate
            var existing = _db.UserAppAccesses.Where(a => a.UserId == id);
            _db.UserAppAccesses.RemoveRange(existing);

            var allApps = new[] { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs", "centraladmin" };
            _db.UserAppAccesses.AddRange(allApps.Select(appKey => new UserAppAccess
            {
                UserId = id,
                AppKey = appKey,
                IsEnabled = req.EnabledApps.Contains(appKey)
            }));

            await _db.SaveChangesAsync();

            _logger.LogInformation("User {Email} approved with role {Role} and apps [{Apps}]",
                user.Email, user.Role, string.Join(", ", req.EnabledApps));

            return Ok(new
            {
                message = "User approved successfully.",
                userId = user.Id,
                role = user.Role,
                enabledApps = req.EnabledApps   // echo back so Flutter can confirm
            });
        }

        // ================================================================
        // ADMIN — REJECT USER
        // ================================================================

        [HttpPost("users/{id:int}/reject")]
        public async Task<IActionResult> RejectUser(int id)
        {
            var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id);
            if (user == null)
                return NotFound(new { error = "User not found." });

            if (string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase))
                return BadRequest(new { error = "Cannot reject an Admin account." });

            _db.Users.Remove(user);
            await _db.SaveChangesAsync();

            return Ok(new { message = "User rejected and deleted.", userId = id });
        }

        // ================================================================
        // ADMIN — ALL USERS
        // ================================================================

        [HttpGet("admin/users")]
        public IActionResult GetAllUsers()
        {
            var users = _db.Users
                .Select(u => new
                {
                    u.Id,
                    u.FullName,
                    u.Email,
                    u.Username,
                    u.Role,
                    u.RequestedRole,
                    u.EmployeeId,
                    u.IsApproved,
                    u.IsOtpVerified,
                    u.IsPasswordSet
                })
                .ToList();

            return Ok(users);
        }

        // ================================================================
        // ADMIN — GET USER BY ID
        // ================================================================

        [HttpGet("admin/users/{id:int}")]
        public IActionResult GetUserById(int id)
        {
            var user = _db.Users.Find(id);
            if (user == null)
                return NotFound(new { error = "User not found." });

            return Ok(user);
        }

        // ================================================================
        // ADMIN — CREATE USER
        // ================================================================

        [HttpPost("admin/users")]
        public async Task<IActionResult> CreateUser([FromBody] AdminCreateUserDto req)
        {
            if (_userService.EmailExists(req.Email))
                return BadRequest(new { error = "Email already exists." });

            if (!RoleService.AllowedRoles.Contains(req.Role))
                return BadRequest(new { error = "Invalid role." });

            var user = new User
            {
                FullName = req.FullName.Trim(),
                Email = req.Email.Trim(),
                Username = req.Username.Trim(),
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.Password),
                Role = req.Role,
                RequestedRole = req.Role,
                EmployeeId = req.EmployeeId,
                IsApproved = true,
                IsPasswordSet = true
            };

            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            return Ok(new { message = "User created.", user.Id });
        }

        // ================================================================
        // ADMIN — UPDATE USER

        [HttpPut("admin/users/{id:int}")]
        public async Task<IActionResult> UpdateUser(int id, [FromBody] AdminUpdateUserDto req)
        {
            if (req == null)
                return BadRequest(new { error = "Body is required." });

            var user = await _db.Users.FindAsync(id);
            if (user == null)
                return NotFound(new { error = "User not found." });

            if (!string.IsNullOrWhiteSpace(req.FullName))
                user.FullName = req.FullName.Trim();

            if (!string.IsNullOrWhiteSpace(req.Role))
            {
                var role = req.Role.Trim();
                if (!RoleService.AllowedRoles.Contains(role))
                    return BadRequest(new { error = "Invalid role." });

                user.Role = role;
                user.RequestedRole = role;
            }

            if (req.IsApproved.HasValue)
                user.IsApproved = req.IsApproved.Value;

            await _db.SaveChangesAsync();
            return Ok(new { message = "User updated." });
        }

        // ================================================================
        // ADMIN — DELETE USER
        // ================================================================

        [HttpDelete("admin/users/{id:int}")]
        public async Task<IActionResult> DeleteUser(int id)
        {
            var user = await _db.Users.FindAsync(id);
            if (user == null)
                return NotFound(new { error = "User not found." });

            if (string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase))
                return BadRequest(new { error = "Cannot delete admin." });

            _db.Users.Remove(user);
            await _db.SaveChangesAsync();
            return Ok(new { message = "User deleted." });
        }

        // ================================================================
        // ADMIN — UPDATE STATUS
        // ================================================================

        [HttpPatch("admin/users/{id:int}/status")]
        public async Task<IActionResult> UpdateStatus(int id, [FromBody] UpdateUserStatusDto dto)
        {
            var user = await _db.Users.FindAsync(id);
            if (user == null)
                return NotFound(new { error = "User not found." });

            user.IsApproved = dto.IsApproved;
            await _db.SaveChangesAsync();
            return Ok(new { message = "Status updated." });
        }

        // ================================================================
        // ADMIN REGISTER
        // ================================================================

        [HttpPost("admin-register")]
        public async Task<IActionResult> AdminRegister([FromBody] AdminRegisterRequest request)
        {
            if (request.Password != request.ConfirmPassword)
                return BadRequest(new { error = "Passwords do not match." });

            if (_userService.EmailExists(request.Email))
                return BadRequest(new { error = "Email already in use." });

            if (_userService.UsernameExists(request.Username))
                return BadRequest(new { error = "Username already in use." });

            var role = (request.Role ?? "User").Trim();
            if (!RoleService.AllowedRoles.Contains(role, StringComparer.OrdinalIgnoreCase))
                return BadRequest(new { error = "Invalid role." });

            var user = new User
            {
                Email = request.Email.Trim(),
                Username = request.Username.Trim(),
                FullName = request.FullName.Trim(),
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.Password),
                Role = role,
                RequestedRole = role,
                FieldName = request.FieldName?.Trim(),
                EmployeeId = string.IsNullOrWhiteSpace(request.EmployeeId) ? null : request.EmployeeId.Trim(),
                IsOtpVerified = false,
                IsApproved = true,
                IsPasswordSet = true
            };

            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            // NEW: Save app access rows
            var allApps = new[] { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs" };
            var accessRows = allApps.Select(appKey => new UserAppAccess
            {
                UserId = user.Id,
                AppKey = appKey,
                IsEnabled = request.EnabledApps.Contains(appKey)
            });
            _db.UserAppAccesses.AddRange(accessRows);
            await _db.SaveChangesAsync();

            return Ok(new { message = "User created successfully.", userId = user.Id, role = user.Role });
        }

        // ================================================================
        // PRIVATE HELPER — Send set-password OTP email
        // ================================================================
        // Change return type to bool
        private async Task<bool> SendSetPasswordEmail(User user)
        {
            if (string.IsNullOrWhiteSpace(user.Email))
            {
                _logger.LogWarning(
                    "Cannot send set-password email for employee {Id} — no email on record.",
                    user.EmployeeId);
                return false;
            }

            // Respect resend guard
            if (user.OTPExpiration.HasValue)
            {
                var otpIssuedAt = user.OTPExpiration.Value - _otpLifetime;
                var resendAllowedAt = otpIssuedAt + _otpResendGuard;
                if (user.OTPExpiration.Value > DateTime.UtcNow && resendAllowedAt > DateTime.UtcNow)
                {
                    _logger.LogInformation(
                        "Resend guard active for {Email} — skipping OTP send.", user.Email);
                    return false;
                }
            }

            var otp = _userService.GenerateNumericOtp(6);
            _userService.SaveOtpForUser(user, otp, _otpLifetime);

            var subject = "Set your password — Action Required";
            var body =
                $"<p>Hello {user.FullName ?? "Employee"},</p>" +
                $"<p>Your employee account has been created.</p>" +
                $"<p>Use the OTP below to set your password:</p>" +
                $"<h2>{otp}</h2>" +
                $"<p>This OTP is valid for {_otpLifetime.TotalMinutes} minutes.</p>" +
                $"<p><strong>Steps:</strong></p>" +
                $"<ol>" +
                $"  <li>Enter this OTP when prompted.</li>" +
                $"  <li>Set your new password.</li>" +
                $"</ol>" +
                $"<p>Your account will be active once an admin approves it.</p>";

            try
            {
                await _emailService.SendEmailAsync(user.Email, subject, body);
                _logger.LogInformation("Set-password OTP sent to {Email}", user.Email);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send set-password OTP to {Email}", user.Email);
                return false;
            }
        }






        [HttpGet("health")]
        [AllowAnonymous]
        [ProducesResponseType(typeof(Models.ApiResponse<object>), 200)]
        [ProducesResponseType(typeof(Models.ApiResponse<object>), 503)]
        public async Task<IActionResult> HealthCheck()
        {
            var checks = new Dictionary<string, object>();
            var healthy = true;

            // Check database connectivity
            try
            {
                var canConnect = await _db.Database.CanConnectAsync();
                checks["database"] = canConnect
                    ? new { status = "healthy" }
                    : new { status = "unhealthy", reason = "Cannot connect" };

                if (!canConnect) healthy = false;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Health check: database connection failed.");
                checks["database"] = new { status = "unhealthy", reason = ex.Message };
                healthy = false;
            }

            // Check JWT configuration
            var jwtKey = _config["Jwt:Key"];
            checks["jwt"] = !string.IsNullOrWhiteSpace(jwtKey)
                ? new { status = "healthy" }
                : new { status = "misconfigured", reason = "JWT Key missing" };

            if (string.IsNullOrWhiteSpace(jwtKey)) healthy = false;

            var payload = new
            {
                status = healthy ? "healthy" : "unhealthy",
                checkedAtUtc = DateTime.UtcNow,
                checks
            };

            return healthy
                ? Ok(Models.ApiResponse<object>.Ok(payload, "Service is healthy."))
                : StatusCode(503, Models.ApiResponse<object>.Fail("One or more health checks failed.", payload));
        }


        // ================================================================
        // SUBMIT APP ACCESS REQUEST (after password set)
        // ================================================================
        [HttpPost("request-apps")]
        public async Task<IActionResult> RequestApps([FromBody] RequestAppsDto req)
        {
            if (string.IsNullOrWhiteSpace(req.Email))
                return BadRequest(new { error = "Email is required." });

            var user = await _db.Users
                .FirstOrDefaultAsync(u => u.Email != null &&
                                           u.Email.ToLower() == req.Email.Trim().ToLower());

            if (user == null)
                return NotFound(new { error = "User not found." });

            if (user.IsApproved)
                return BadRequest(new { error = "User already approved." });

            // Validate app keys
            var validApps = new[] { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs" };
            var filtered = req.RequestedApps
                .Where(a => validApps.Contains(a.ToLower()))
                .ToList();

            // Save as comma-separated string
            user.RequestedApps = string.Join(",", filtered);
            await _db.SaveChangesAsync();

            return Ok(new { message = "App access request submitted." });
        }

        // ================================================================
        // ADMIN — GET USER APP ACCESS
        // ================================================================
        [HttpGet("admin/users/{id:int}/app-access")]
        public async Task<IActionResult> GetUserAppAccess(int id)
        {
            var accesses = await _db.UserAppAccesses
                .Where(x => x.UserId == id)
                .ToListAsync();

            var allApps = new[] { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs" };

            // Return all apps with enabled status
            var result = allApps.Select(appKey => new
            {
                appKey,
                isEnabled = accesses.Any(a => a.AppKey == appKey && a.IsEnabled)
            });

            return Ok(result);
        }

        // ================================================================
        // ADMIN — UPDATE USER APP ACCESS
        // ================================================================
        [HttpPut("admin/users/{id:int}/app-access")]
        public async Task<IActionResult> UpdateUserAppAccess(int id, [FromBody] UpdateAppAccessDto req)
        {
            var user = await _db.Users.FindAsync(id);
            if (user == null) return NotFound(new { error = "User not found." });

            // Remove existing and recreate
            var existing = _db.UserAppAccesses.Where(a => a.UserId == id);
            _db.UserAppAccesses.RemoveRange(existing);

            var allApps = new[] { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs", "centraladmin" };
            _db.UserAppAccesses.AddRange(allApps.Select(appKey => new UserAppAccess
            {
                UserId = id,
                AppKey = appKey,
                IsEnabled = req.EnabledApps.Contains(appKey)
            }));

            await _db.SaveChangesAsync();
            return Ok(new { message = "App access updated." });
        }


        [HttpPost("test-email")]
        public async Task<IActionResult> TestEmail([FromBody] TestEmailRequest req)
        {
            try
            {
                await _emailService.SendEmailAsync(req.Email, "Test OTP Email", "<h2>Test email working!</h2>");
                return Ok(new { message = "Email sent successfully to " + req.Email });
            }
            catch (Exception ex)
            {
                return StatusCode(500, new
                {
                    error = ex.Message,
                    inner = ex.InnerException?.Message,
                    inner2 = ex.InnerException?.InnerException?.Message,
                    stackTrace = ex.StackTrace
                });
            }
        }




        // ================================================================
        // USER — SUBMIT ACCESS REQUEST
        // ================================================================
        [HttpPost("access-requests")]
        public async Task<IActionResult> SubmitAccessRequest([FromBody] SubmitAccessRequestDto req)
        {
            // Manual token read — same pattern as rest of controller
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return Unauthorized(new { error = "No token provided." });

            var token = authHeader.Substring("Bearer ".Length).Trim();
            int userId;
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var userIdStr = jwtToken.Claims
                    .FirstOrDefault(c => c.Type == "nameid"
                                      || c.Type == "sub"
                                      || c.Type == ClaimTypes.NameIdentifier)
                    ?.Value;

                if (string.IsNullOrWhiteSpace(userIdStr) || !int.TryParse(userIdStr, out userId))
                    return Unauthorized(new { error = "Invalid token." });
            }
            catch
            {
                return Unauthorized(new { error = "Invalid token." });
            }

            var validApps = new[] { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs" };
            var errors = new List<string>();
            var toInsert = new List<AppAccessRequest>();

            foreach (var appKey in req.AppKeys)
            {
                if (!validApps.Contains(appKey.ToLower()))
                {
                    errors.Add($"Invalid app key: {appKey}");
                    continue;
                }

                var alreadyHas = await _db.UserAppAccesses
                    .AnyAsync(a => a.UserId == userId && a.AppKey == appKey && a.IsEnabled);
                if (alreadyHas)
                {
                    errors.Add($"You already have access to {appKey}.");
                    continue;
                }

                var pendingExists = await _db.AppAccessRequests
                    .AnyAsync(r => r.UserId == userId && r.AppKey == appKey && r.Status == "Pending");
                if (pendingExists)
                {
                    errors.Add($"You already have a pending request for {appKey}.");
                    continue;
                }

                toInsert.Add(new AppAccessRequest
                {
                    UserId = userId,
                    AppKey = appKey.ToLower(),
                    Reason = req.Reason?.Trim(),
                    Status = "Pending",
                    RequestedAt = DateTime.UtcNow,
                });
            }

            if (!toInsert.Any())
                return BadRequest(new { error = "No valid requests to submit.", details = errors });

            _db.AppAccessRequests.AddRange(toInsert);
            await _db.SaveChangesAsync();

            return Ok(new
            {
                message = "Request submitted successfully.",
                submitted = toInsert.Count,
                skipped = errors
            });
        }

        // ================================================================
        // USER — GET MY REQUESTS
        // ================================================================
        [HttpGet("access-requests/my")]
        public async Task<IActionResult> GetMyRequests()
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return Unauthorized(new { error = "No token provided." });

            var token = authHeader.Substring("Bearer ".Length).Trim();
            int userId;
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var userIdStr = jwtToken.Claims
                    .FirstOrDefault(c => c.Type == "nameid"
                                      || c.Type == "sub"
                                      || c.Type == ClaimTypes.NameIdentifier)
                    ?.Value;

                if (string.IsNullOrWhiteSpace(userIdStr) || !int.TryParse(userIdStr, out userId))
                    return Unauthorized(new { error = "Invalid token." });
            }
            catch
            {
                return Unauthorized(new { error = "Invalid token." });
            }

            var requests = await _db.AppAccessRequests
                .Where(r => r.UserId == userId)
                .OrderByDescending(r => r.RequestedAt)
                .Select(r => new
                {
                    r.Id,
                    r.AppKey,
                    r.Reason,
                    r.Status,
                    r.RequestedAt,
                    r.ReviewedAt,
                    r.ReviewedBy
                })
                .ToListAsync();

            return Ok(requests);
        }

        // ================================================================
        // ADMIN — GET ALL ACCESS REQUESTS
        // ================================================================
        [HttpGet("admin/access-requests")]
        public async Task<IActionResult> GetAllAccessRequests([FromQuery] string status = "Pending")
        {
            // Manual admin check
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return Unauthorized(new { error = "No token provided." });

            var token = authHeader.Substring("Bearer ".Length).Trim();
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var role = jwtToken.Claims.FirstOrDefault(c => c.Type == "role")?.Value;
                if (role != "Admin")
                    return Unauthorized(new { error = "Admin access required." });
            }
            catch
            {
                return Unauthorized(new { error = "Invalid token." });
            }

            var query = _db.AppAccessRequests
                .Include(r => r.User)
                .AsQueryable();

            if (!string.Equals(status, "All", StringComparison.OrdinalIgnoreCase))
                query = query.Where(r => r.Status == status);

            var requests = await query
                .OrderByDescending(r => r.RequestedAt)
                .Select(r => new
                {
                    r.Id,
                    r.UserId,
                    userName = r.User.FullName,
                    userEmail = r.User.Email,
                    r.AppKey,
                    r.Reason,
                    r.Status,
                    r.RequestedAt,
                    r.ReviewedAt,
                    r.ReviewedBy
                })
                .ToListAsync();

            return Ok(requests);
        }

        // ================================================================
        // ADMIN — APPROVE REQUEST
        // ================================================================
        [HttpPost("admin/access-requests/{id:int}/approve")]
        public async Task<IActionResult> ApproveAccessRequest(int id)
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return Unauthorized(new { error = "No token provided." });

            var token = authHeader.Substring("Bearer ".Length).Trim();
            string adminEmail = "admin";
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var role = jwtToken.Claims.FirstOrDefault(c => c.Type == "role")?.Value;
                if (role != "Admin")
                    return Unauthorized(new { error = "Admin access required." });

                adminEmail = jwtToken.Claims
                    .FirstOrDefault(c => c.Type == "email"
                                      || c.Type == "unique_name"
                                      || c.Type == ClaimTypes.Email)
                    ?.Value ?? "admin";
            }
            catch
            {
                return Unauthorized(new { error = "Invalid token." });
            }

            var request = await _db.AppAccessRequests.FindAsync(id);
            if (request == null)
                return NotFound(new { error = "Request not found." });

            if (request.Status != "Pending")
                return BadRequest(new { error = "Request is no longer pending." });

            request.Status = "Approved";
            request.ReviewedAt = DateTime.UtcNow;
            request.ReviewedBy = adminEmail;

            var existing = await _db.UserAppAccesses
                .FirstOrDefaultAsync(a => a.UserId == request.UserId
                                       && a.AppKey == request.AppKey);
            if (existing != null)
                existing.IsEnabled = true;
            else
                _db.UserAppAccesses.Add(new UserAppAccess
                {
                    UserId = request.UserId,
                    AppKey = request.AppKey,
                    IsEnabled = true
                });

            await _db.SaveChangesAsync();
            return Ok(new { message = "Request approved. User will see the app on next login." });
        }

        // ================================================================
        // ADMIN — REJECT REQUEST
        // ================================================================
        [HttpPost("admin/access-requests/{id:int}/reject")]
        public async Task<IActionResult> RejectAccessRequest(int id, [FromBody] RejectAccessRequestDto? req)
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return Unauthorized(new { error = "No token provided." });

            var token = authHeader.Substring("Bearer ".Length).Trim();
            string adminEmail = "admin";
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var role = jwtToken.Claims.FirstOrDefault(c => c.Type == "role")?.Value;
                if (role != "Admin")
                    return Unauthorized(new { error = "Admin access required." });

                adminEmail = jwtToken.Claims
                    .FirstOrDefault(c => c.Type == "email"
                                      || c.Type == "unique_name"
                                      || c.Type == ClaimTypes.Email)
                    ?.Value ?? "admin";
            }
            catch
            {
                return Unauthorized(new { error = "Invalid token." });
            }

            var request = await _db.AppAccessRequests.FindAsync(id);
            if (request == null)
                return NotFound(new { error = "Request not found." });

            if (request.Status != "Pending")
                return BadRequest(new { error = "Request is no longer pending." });

            request.Status = "Rejected";
            request.ReviewedAt = DateTime.UtcNow;
            request.ReviewedBy = adminEmail;

            await _db.SaveChangesAsync();
            return Ok(new { message = "Request rejected." });
        }
    }
}