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
        private readonly SessionService _sessions;
        private readonly RefreshCookieService _cookies;
        private readonly LocalTestAuthService _localTest;
        private readonly TimeSpan _otpLifetime = TimeSpan.FromMinutes(10);
        private readonly TimeSpan _otpResendGuard = TimeSpan.FromMinutes(1);

        // ── Valid app keys — single source of truth ──
        private static readonly string[] ValidAppKeys =
            { "hiring", "travel", "plasma", "padeye", "emailcontacts", "developerdocs" };

        public AuthController(
            UserService userService,
            JwtTokenService tokenService,
            AuthDbContext db,
            IEmailService emailService,
            ILogger<AuthController> logger, IConfiguration config,
            SessionService sessions, RefreshCookieService cookies,
            LocalTestAuthService localTest)
        {
            _localTest = localTest;
            _sessions = sessions;
            _cookies = cookies;
            _userService = userService;
            _tokenService = tokenService;
            _db = db;
            _emailService = emailService;
            _logger = logger;
            _config = config;
        }

        // ── Helper: extract admin status from JWT ─────────────────────
        //private bool IsCallerAdmin()
        //{
        //    var authHeader = Request.Headers["Authorization"].ToString();
        //    if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
        //        return false;

        //    try
        //    {
        //        var token = authHeader.Substring("Bearer ".Length).Trim();
        //        var handler = new JwtSecurityTokenHandler();
        //        var jwtToken = handler.ReadJwtToken(token);

        //        var isAdmin = jwtToken.Claims
        //            .FirstOrDefault(c => c.Type == "is_admin")?.Value;

        //        // Case-insensitive: handles "true", "True", "TRUE"
        //        return string.Equals(isAdmin, "true", StringComparison.OrdinalIgnoreCase);
        //    }
        //    catch { return false; }
        //}

        private bool IsCallerAdmin()
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return false;

            try
            {
                var token = authHeader.Substring("Bearer ".Length).Trim();
                var handler = new JwtSecurityTokenHandler();
                var jwt = handler.ReadJwtToken(token);

                // Print ALL claims for debugging — remove after fix
                foreach (var c in jwt.Claims)
                    _logger.LogInformation("CLAIM: {Type} = {Value}", c.Type, c.Value);

                // Check 1: is_admin claim
                var isAdminClaim = jwt.Claims
                    .FirstOrDefault(c => c.Type == "is_admin")?.Value;
                if (string.Equals(isAdminClaim, "true", StringComparison.OrdinalIgnoreCase))
                    return true;

                // Check 2: centraladmin in enabled_apps
                var enabledApps = jwt.Claims
                    .FirstOrDefault(c => c.Type == "enabled_apps")?.Value ?? "";
                if (enabledApps.Split(',').Any(a =>
                    a.Trim().Equals("centraladmin", StringComparison.OrdinalIgnoreCase)))
                    return true;

                // Check 3: old role claim backward compat
                var role = jwt.Claims
                    .FirstOrDefault(c => c.Type == "role")?.Value;
                if (string.Equals(role, "Admin", StringComparison.OrdinalIgnoreCase))
                    return true;

                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "IsCallerAdmin failed");
                return false;
            }
        }


        // ── Helper: extract email from JWT ────────────────────────────
        private string GetCallerEmail()
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return "admin";

            try
            {
                var token = authHeader.Substring("Bearer ".Length).Trim();
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                return jwtToken.Claims
                    .FirstOrDefault(c => c.Type == "email" || c.Type == "unique_name" || c.Type == ClaimTypes.Email)
                    ?.Value ?? "admin";
            }
            catch { return "admin"; }
        }

        // ── Helper: extract userId from JWT ───────────────────────────
        private int? GetCallerUserId()
        {
            var authHeader = Request.Headers["Authorization"].ToString();
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer "))
                return null;

            try
            {
                var token = authHeader.Substring("Bearer ".Length).Trim();
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var userIdStr = jwtToken.Claims
                    .FirstOrDefault(c => c.Type == "nameid" || c.Type == "sub" || c.Type == ClaimTypes.NameIdentifier)
                    ?.Value;

                if (!string.IsNullOrWhiteSpace(userIdStr) && int.TryParse(userIdStr, out var userId))
                    return userId;
            }
            catch { }
            return null;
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

            // Local test Admin: answered entirely in memory (no DB / HR / external calls). Only when the
            // gate is open (Development + localhost + configured); otherwise it falls through and is
            // treated like any unknown employee code.
            if (_localTest.IsTestIdentifier(identifier) && _localTest.IsActive(HttpContext))
                return IssueLocalTestLogin(request.Password, request.ReturnUrl, request.RememberMe ?? true);

            try
            {
                var empMaster = await _db.EmployeeMasters
                    .FirstOrDefaultAsync(e => e.EmployeeCode != null &&
                                              e.EmployeeCode.ToLower() == identifier.ToLower());

                if (empMaster != null)
                    return await HandleEmployeeCodeLogin(
                        empMaster, request.Password, request.ReturnUrl, request.RememberMe ?? true);

                var user = _userService.FindByIdentifier(identifier);
                if (user == null)
                    return Unauthorized(new { error = "Invalid credentials." });

                if (!_userService.VerifyPassword(user, request.Password))
                    return Unauthorized(new { error = "Invalid credentials." });

                if (!user.IsApproved)
                    return StatusCode(403, new { error = "Account not yet approved." });

                var accesses = await _db.UserAppAccesses
                    .Where(x => x.UserId == user.Id)
                    .ToListAsync();

                return await IssueLoginAsync(user, accesses, request.ReturnUrl, request.RememberMe ?? true);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unhandled exception in Login for identifier {Id}", identifier);
                return StatusCode(500, new
                {
                    error = "Unexpected error during login.",
                    detail = ex.Message,
                    inner = ex.InnerException?.Message,
                });
            }
        }

        // ================================================================
        // LOCAL TEST ADMIN LOGIN (Development + localhost only; stateless)
        // ================================================================
        private IActionResult IssueLocalTestLogin(string password, string? returnUrl, bool rememberMe)
        {
            if (!_localTest.VerifyPassword(password))
                return Unauthorized(new { error = "Invalid credentials." });

            var now = DateTime.UtcNow;
            var refresh = _localTest.IssueRefresh(rememberMe, now);
            var token = BuildLocalTestAccessToken();
            var device = _cookies.BuildDeviceInfo(HttpContext);

            var native = _cookies.IsNativeClient(Request);
            if (!native) AppendLocalTestCookie(refresh, now);

            var body = new Dictionary<string, object?>
            {
                ["token"] = token,
                ["expiresIn"] = AccessTokenSeconds(),
                ["sessionId"] = "localtest",
                ["deviceId"] = device.DeviceId,
                ["rememberMe"] = rememberMe,
            };
            if (native) body["refreshToken"] = refresh.Token;
            NoStore();
            return Ok(body);
        }

        private string BuildLocalTestAccessToken() =>
            _tokenService.GenerateToken(_localTest.BuildUser(), _localTest.BuildAccesses(), null,
                new[] { new Claim(LocalTestAuthService.ClaimName, "true") });

        private void AppendLocalTestCookie(LocalTestAuthService.Issued r, DateTime now) =>
            _cookies.Append(HttpContext, r.Token,
                new UserSession { RememberMe = r.RememberMe, ExpiresAtUtc = r.ExpiresAtUtc }, now);

        private IActionResult RefreshLocalTest(string raw, bool native)
        {
            var now = DateTime.UtcNow;
            if (!_localTest.IsActive(HttpContext) || !_localTest.TryValidateRefresh(raw, now, out var rm, out var iat))
            {
                if (!native) _cookies.Delete(HttpContext);
                return Unauthorized(new { error = "Session not found. Please sign in again.", code = "SESSION_INVALID" });
            }
            var next = _localTest.IssueRefresh(rm, now, iat);   // sliding; absolute max kept from original iat
            if (!native) AppendLocalTestCookie(next, now);
            var user = _localTest.BuildUser();
            var resp = new Dictionary<string, object?>
            {
                ["token"] = BuildLocalTestAccessToken(),
                ["expiresIn"] = AccessTokenSeconds(),
                ["email"] = user.Email,
                ["enabledApps"] = _localTest.BuildAccesses().Select(a => a.AppKey).ToList(),
                ["isAdmin"] = true,
                ["sessionId"] = "localtest",
                ["deviceId"] = _cookies.BuildDeviceInfo(HttpContext).DeviceId,
                ["rememberMe"] = rm,
            };
            if (native) resp["refreshToken"] = next.Token;
            return Ok(resp);
        }

        // ================================================================
        // EMPLOYEE CODE LOGIN
        // ================================================================
        private async Task<IActionResult> HandleEmployeeCodeLogin(
            EmployeeMaster master, string password, string? returnUrl, bool rememberMe)
        {
            var normalizedStatus = master.Status?.Trim().ToLower();
            if (normalizedStatus != "active")
                return StatusCode(403, new { error = "Your account is inactive. Please contact HR." });

            var existingUser = await _db.Users
                .FirstOrDefaultAsync(u => u.EmployeeId != null &&
                                          u.EmployeeId.ToLower() == master.EmployeeCode!.ToLower());

            // ── CASE A: First time — auto-create user ─────────────────
            if (existingUser == null)
            {
                var newUser = new User
                {
                    FullName = master.FullName ?? "Employee",
                    Email = master.Email,
                    Username = master.EmployeeCode,
                    EmployeeId = master.EmployeeCode,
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

                if (string.IsNullOrWhiteSpace(master.Email))
                {
                    return StatusCode(202, new
                    {
                        requiresEmail = true,
                        employeeCode = master.EmployeeCode,
                        message = "Account created. Please provide your email to receive a password setup OTP."
                    });
                }

                await SendSetPasswordEmail(newUser);
                return StatusCode(202, new
                {
                    requiresEmail = false,
                    email = master.Email,
                    message = "Account created. Please check your email..."
                });
            }

            // ── CASE B: Exists but no email yet ───────────────────────
            if (string.IsNullOrWhiteSpace(existingUser.Email) && !existingUser.IsPasswordSet)
            {
                return StatusCode(202, new
                {
                    requiresEmail = true,
                    employeeCode = master.EmployeeCode,
                    message = "Please provide your email to receive a password setup OTP."
                });
            }

            // ── CASE C: Password not yet set ──────────────────────────
            if (!existingUser.IsPasswordSet)
            {
                await SendSetPasswordEmail(existingUser);
                return StatusCode(403, new
                {
                    message = "Password not set yet. A new setup OTP has been sent to your email.",
                    email = existingUser.Email
                });
            }

            // ── CASE D: Pending admin approval ────────────────────────
            if (!existingUser.IsApproved)
                return StatusCode(403, new { error = "Account is pending admin approval." });

            // ── CASE E: All good — verify password & issue JWT ────────
            if (!_userService.VerifyPassword(existingUser, password))
                return Unauthorized(new { error = "Invalid credentials." });

            var accesses = await _db.UserAppAccesses.Where(x => x.UserId == existingUser.Id).ToListAsync();
            return await IssueLoginAsync(existingUser, accesses, returnUrl, rememberMe);
        }

        // ================================================================
        // SESSION ISSUANCE — shared by both login paths
        // ================================================================
        private async Task<IActionResult> IssueLoginAsync(
            User user, List<UserAppAccess> accesses, string? returnUrl, bool rememberMe)
        {
            var device = _cookies.BuildDeviceInfo(HttpContext);
            var (session, refreshToken) = await _sessions.CreateAsync(user, rememberMe, device, HttpContext.RequestAborted);
            var token = _tokenService.GenerateToken(user, accesses, session.Id);

            // Successful sign-in (real accounts only) for the User Activity report.
            try
            {
                _db.UserActivityEvents.Add(new UserActivityEvent
                { UserId = user.Id, Kind = ActivityKinds.Login, OccurredAtUtc = DateTime.UtcNow });
                await _db.SaveChangesAsync();
            }
            catch (Exception ex) { _logger.LogWarning(ex, "Could not record login activity"); }

            var native = _cookies.IsNativeClient(Request);
            if (!native)
                _cookies.Append(HttpContext, refreshToken, session, DateTime.UtcNow);

            var body = new Dictionary<string, object?>
            {
                ["token"] = token,
                ["expiresIn"] = AccessTokenSeconds(),
                ["sessionId"] = session.Id.ToString("N"),
                ["deviceId"] = session.DeviceId,
                ["rememberMe"] = rememberMe,
            };
            // Browsers get the refresh token ONLY as an HttpOnly cookie.
            if (native) body["refreshToken"] = refreshToken;

            if (!string.IsNullOrWhiteSpace(returnUrl))
            {
                var safeToken = Uri.EscapeDataString(token);
                body["redirect"] = $"{returnUrl}?token={safeToken}";
            }

            NoStore();
            return Ok(body);
        }

        private int AccessTokenSeconds() =>
            (_config.GetValue<int?>("Jwt:ExpiryMinutes") ?? 60) * 60;

        private void NoStore()
        {
            Response.Headers.CacheControl = "no-store";
            Response.Headers.Pragma = "no-cache";
        }

        // ================================================================
        // REFRESH — rotate the refresh token, return a fresh access token.
        // Browser: token comes from the HttpOnly cookie (CSRF-guarded).
        // Native : token comes from the JSON body.
        // Only a 401 means "this session is over"; anything else is transient.
        // ================================================================
        public class RefreshRequest
        {
            public string? RefreshToken { get; set; }
        }

        [HttpPost("refresh")]
        [EnableRateLimiting("refresh")]
        public async Task<IActionResult> Refresh([FromBody] RefreshRequest? body)
        {
            NoStore();
            var native = _cookies.IsNativeClient(Request);
            string? raw;

            if (native)
            {
                raw = body?.RefreshToken;
            }
            else
            {
                if (!_cookies.ValidateCsrf(Request, out var why))
                {
                    _logger.LogWarning("Refresh rejected by CSRF guard: {Reason}", why);
                    // 403, not 401: a blocked request says nothing about the session.
                    return StatusCode(403, new { error = "Request blocked.", code = "CSRF_FAILED" });
                }
                raw = _cookies.ReadCookie(Request);
            }

            if (string.IsNullOrWhiteSpace(raw))
                return Unauthorized(new { error = "No session.", code = "NO_SESSION" });

            if (LocalTestAuthService.LooksLikeLocalTestToken(raw))
                return RefreshLocalTest(raw, native);

            var result = await _sessions.RefreshAsync(
                raw, rotateOnReplay: native, _cookies.BuildDeviceInfo(HttpContext), HttpContext.RequestAborted);

            if (result.Status != RefreshStatus.Ok)
            {
                if (!native) _cookies.Delete(HttpContext);
                return Unauthorized(new
                {
                    error = result.Status switch
                    {
                        RefreshStatus.Expired => "Your session has expired. Please sign in again.",
                        RefreshStatus.AccountDisabled => "Your account is disabled.",
                        RefreshStatus.Revoked or RefreshStatus.TokenReuse => "Your session was ended. Please sign in again.",
                        _ => "Session not found. Please sign in again.",
                    },
                    code = result.Status switch
                    {
                        RefreshStatus.Expired => "SESSION_EXPIRED",
                        RefreshStatus.AccountDisabled => "ACCOUNT_DISABLED",
                        RefreshStatus.Revoked or RefreshStatus.TokenReuse => "SESSION_REVOKED",
                        _ => "SESSION_INVALID",
                    }
                });
            }

            var user = result.User!;
            var session = result.Session!;
            var token = _tokenService.GenerateToken(user, result.Accesses, session.Id);

            if (result.NewRefreshToken != null && !native)
                _cookies.Append(HttpContext, result.NewRefreshToken, session, DateTime.UtcNow);

            var enabledApps = result.Accesses.Where(a => a.IsEnabled).Select(a => a.AppKey).ToList();
            var resp = new Dictionary<string, object?>
            {
                ["token"] = token,
                ["expiresIn"] = AccessTokenSeconds(),
                ["email"] = user.Email ?? "",
                ["enabledApps"] = enabledApps,
                ["isAdmin"] = user.IsAdmin,
                ["sessionId"] = session.Id.ToString("N"),
                ["deviceId"] = session.DeviceId,
                ["rememberMe"] = session.RememberMe,
            };
            if (native && result.NewRefreshToken != null) resp["refreshToken"] = result.NewRefreshToken;
            return Ok(resp);
        }

        // ================================================================
        // LOGOUT — the only user-initiated way to end a session.
        // Idempotent; always clears the cookie.
        // ================================================================
        [HttpPost("logout")]
        public async Task<IActionResult> Logout([FromBody] RefreshRequest? body)
        {
            NoStore();
            var native = _cookies.IsNativeClient(Request);
            if (!native && !_cookies.ValidateCsrf(Request, out _))
                return StatusCode(403, new { error = "Request blocked.", code = "CSRF_FAILED" });

            var raw = native ? body?.RefreshToken : _cookies.ReadCookie(Request);
            if (!string.IsNullOrWhiteSpace(raw) && !LocalTestAuthService.LooksLikeLocalTestToken(raw))
                await _sessions.RevokeByTokenAsync(raw, "logout", HttpContext.RequestAborted);

            if (!native) _cookies.Delete(HttpContext);
            return Ok(new { message = "Logged out." });
        }

        // ================================================================
        // DEVICE SESSIONS (for the signed-in user)
        // ================================================================
        [Authorize]
        [HttpGet("sessions")]
        public async Task<IActionResult> ListSessions()
        {
            var userId = GetCallerUserId();
            if (userId == null) return Unauthorized();

            var current = User.FindFirst("sid")?.Value;
            var list = await _sessions.ListActiveAsync(userId.Value, HttpContext.RequestAborted);
            return Ok(list.Select(s => new
            {
                id = s.Id.ToString("N"),
                deviceId = s.DeviceId,
                deviceName = s.DeviceName,
                platform = s.Platform,
                ipAddress = s.IpAddress,
                createdAt = s.CreatedAtUtc,
                lastUsedAt = s.LastUsedAtUtc,
                expiresAt = s.ExpiresAtUtc,
                rememberMe = s.RememberMe,
                isCurrent = current != null && string.Equals(current, s.Id.ToString("N"), StringComparison.OrdinalIgnoreCase),
            }));
        }

        [Authorize]
        [HttpDelete("sessions/{id}")]
        public async Task<IActionResult> RevokeSession(string id)
        {
            var userId = GetCallerUserId();
            if (userId == null) return Unauthorized();
            if (!Guid.TryParseExact(id, "N", out var sid) && !Guid.TryParse(id, out sid))
                return BadRequest(new { error = "Invalid session id." });

            var ok = await _sessions.RevokeAsync(userId.Value, sid, "revoked_by_user", HttpContext.RequestAborted);
            return ok ? Ok(new { message = "Session revoked." }) : NotFound(new { error = "Session not found." });
        }

        [Authorize]
        [HttpPost("logout-all")]
        public async Task<IActionResult> LogoutAll([FromQuery] bool includeCurrent = true)
        {
            var userId = GetCallerUserId();
            if (userId == null) return Unauthorized();

            Guid? except = null;
            if (!includeCurrent && Guid.TryParseExact(User.FindFirst("sid")?.Value, "N", out var cur))
                except = cur;

            var n = await _sessions.RevokeAllForUserAsync(userId.Value, "logout_all", except, HttpContext.RequestAborted);
            if (includeCurrent && !_cookies.IsNativeClient(Request)) _cookies.Delete(HttpContext);
            return Ok(new { message = "Sessions revoked.", count = n });
        }

        // ================================================================
        // SUBMIT EMAIL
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

                var user = await _db.Users
                    .FirstOrDefaultAsync(u => u.EmployeeId != null &&
                                              u.EmployeeId.ToLower() == empCode.ToLower());

                if (user == null)
                    return BadRequest(new { error = "Employee account not found. Please login first." });

                if (user.IsPasswordSet)
                    return BadRequest(new { error = "Password already set. Please login normally." });

                var emailTaken = await _db.Users
                    .AnyAsync(u => u.Email != null && u.Email.ToLower() == email && u.Id != user.Id);

                if (emailTaken)
                    return BadRequest(new { error = "This email is already associated with another account." });

                user.Email = email;
                await _db.SaveChangesAsync();

                var master = await _db.EmployeeMasters
                    .FirstOrDefaultAsync(e => e.EmployeeCode != null &&
                                              e.EmployeeCode.ToLower() == empCode.ToLower());

                if (master != null)
                {
                    master.Email = email;
                    await _db.SaveChangesAsync();
                }

                await SendSetPasswordEmail(user);

                return Ok(new { message = "OTP sent to your email." });
            }
            catch (Exception ex)
            {
                return StatusCode(500, new
                {
                    error = ex.Message,
                    inner = ex.InnerException?.Message,
                });
            }
        }

        // ================================================================
        // FORGOT PASSWORD BY CODE
        // ================================================================
        [HttpPost("forgot-password-by-code")]
        public async Task<IActionResult> ForgotPasswordByCode([FromBody] ForgotByCodeRequest req)
        {
            if (string.IsNullOrWhiteSpace(req.EmployeeCode) || string.IsNullOrWhiteSpace(req.Email))
                return BadRequest(new { error = "Employee code and email are required." });

            var code = req.EmployeeCode.Trim();
            var email = req.Email.Trim().ToLower();

            var master = await _db.EmployeeMasters
                .FirstOrDefaultAsync(e => e.EmployeeCode != null &&
                                          e.EmployeeCode.ToLower() == code.ToLower());

            if (master == null)
                return BadRequest(new { error = "Employee code not found." });

            if (master.Status?.Trim().ToLower() != "active")
                return BadRequest(new { error = "Your account is inactive." });

            var emailTaken = await _db.Users.AnyAsync(u =>
                u.Email != null && u.Email.ToLower() == email &&
                u.EmployeeId != null && u.EmployeeId.ToLower() != code.ToLower());

            if (emailTaken)
                return BadRequest(new { error = "This email is already linked to another account." });

            master.Email = email;
            await _db.SaveChangesAsync();

            var user = await _db.Users.FirstOrDefaultAsync(u =>
                u.EmployeeId != null && u.EmployeeId.ToLower() == code.ToLower());

            if (user == null)
            {
                user = new User
                {
                    FullName = master.FullName ?? "Employee",
                    Email = email,
                    Username = master.EmployeeCode,
                    EmployeeId = master.EmployeeCode,
                    IsApproved = false,
                    IsPasswordSet = false,
                    PasswordHash = null,
                };
                _db.Users.Add(user);
                await _db.SaveChangesAsync();
            }
            else
            {
                user.Email = email;
                await _db.SaveChangesAsync();
            }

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

        // ================================================================
        // FORGOT PASSWORD
        // ================================================================
        [HttpPost("forgot-password")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequest req)
        {
            if (string.IsNullOrWhiteSpace(req?.Email))
                return BadRequest(new { error = "Email is required." });

            var email = req.Email.Trim().ToLowerInvariant();

            var user = await _db.Users
                .FirstOrDefaultAsync(u => u.Email != null && u.Email.ToLower() == email);

            if (user == null)
            {
                var master = await _db.EmployeeMasters
                    .FirstOrDefaultAsync(e => e.Email != null && e.Email.ToLower() == email);

                if (master == null)
                    return Ok(new { message = "If the email exists, an OTP has been sent." });

                var newUser = new User
                {
                    FullName = master.FullName ?? "Employee",
                    Email = master.Email,
                    Username = master.EmployeeCode,
                    EmployeeId = master.EmployeeCode,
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
                    _logger.LogError(ex, "Failed to auto-create user for employee {Code}", master.EmployeeCode);
                    return Ok(new { message = "If the email exists, an OTP has been sent." });
                }

                await SendSetPasswordEmail(newUser);
                return Ok(new { message = "If the email exists, an OTP has been sent." });
            }

            if (user.OTPExpiration.HasValue)
            {
                var now = DateTime.UtcNow;
                var otpExpiry = user.OTPExpiration.Value;
                var otpIssuedAt = otpExpiry - _otpLifetime;
                var resendAllowedAt = otpIssuedAt + _otpResendGuard;

                if (otpExpiry > now && resendAllowedAt > now)
                    return BadRequest(new { error = "An OTP was recently sent. Please wait before requesting another." });
            }

            if (!user.IsPasswordSet)
            {
                var sent = await SendSetPasswordEmail(user);
                if (!sent)
                    return StatusCode(500, new { error = "Failed to send OTP. Please try again." });
            }
            else
            {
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
        // RESET PASSWORD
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

            // A password reset signs the account out everywhere.
            await _sessions.RevokeAllForUserAsync(user.Id, "password_reset");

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

                var existsInMaster = await _db.EmployeeMasters.AnyAsync(e =>
                    e.EmployeeCode != null &&
                    e.EmployeeCode.ToLower() == request.EmployeeId.Trim().ToLower());

                if (existsInMaster)
                    return BadRequest(new
                    {
                        error = "This Employee ID belongs to an existing employee. Use your employee code on the login page instead of registering."
                    });
            }

            // ── Role logic REMOVED — central app doesn't assign roles ──
            var user = _userService.CreateUser(request);

            return Ok(new
            {
                message = "Registration submitted. Waiting for approval.",
                userId = user.Id,
            });
        }

        // ================================================================
        // ADMIN — PENDING USERS
        // ================================================================
        [HttpGet("pending-users")]
        public async Task<IActionResult> GetPendingUsers()
        {
            var pending = await _db.Users
                .Where(u => !u.IsApproved)
                .Select(u => new
                {
                    u.Id,
                    u.FullName,
                    u.Email,
                    u.Username,
                    u.EmployeeId,
                    u.IsApproved,
                    u.IsPasswordSet,
                    // Pull requested app keys from AppAccessRequests table
                    RequestedApps = string.Join(",",
                        _db.AppAccessRequests
                            .Where(r => r.UserId == u.Id && r.Status == "Pending")
                            .Select(r => r.AppKey)
                    )
                })
                .ToListAsync();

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

            user.IsApproved = true;
            user.IsAdmin = req.IsAdmin;

            // Remove any existing app access rows and recreate
            var existing = _db.UserAppAccesses.Where(a => a.UserId == id);
            _db.UserAppAccesses.RemoveRange(existing);

            var allApps = ValidAppKeys.Concat(new[] { "centraladmin" }).ToArray();
            _db.UserAppAccesses.AddRange(allApps.Select(appKey => new UserAppAccess
            {
                UserId = id,
                AppKey = appKey,
                IsEnabled = req.EnabledApps.Contains(appKey)
            }));

            await _db.SaveChangesAsync();

            _logger.LogInformation("User {Email} approved with apps [{Apps}]",
                user.Email, string.Join(", ", req.EnabledApps));

            return Ok(new
            {
                message = "User approved successfully.",
                userId = user.Id,
                enabledApps = req.EnabledApps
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

            if (user.IsAdmin)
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
                    u.EmployeeId,
                    u.IsApproved,
                    u.IsAdmin,
                    u.IsOtpVerified,
                    u.IsPasswordSet,
                    EnabledApps = _db.UserAppAccesses
                        .Where(a => a.UserId == u.Id && a.IsEnabled)
                        .Select(a => a.AppKey)
                        .ToList()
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

            var user = new User
            {
                FullName = req.FullName.Trim(),
                Email = req.Email.Trim(),
                Username = req.Username.Trim(),
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.Password),
                EmployeeId = req.EmployeeId,
                IsApproved = true,
                IsPasswordSet = true,
                IsAdmin = req.IsAdmin,
            };

            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            // Save app access rows
            var allApps = ValidAppKeys.Concat(new[] { "centraladmin" }).ToArray();
            var accessRows = allApps.Select(appKey => new UserAppAccess
            {
                UserId = user.Id,
                AppKey = appKey,
                IsEnabled = req.EnabledApps.Contains(appKey)
            });
            _db.UserAppAccesses.AddRange(accessRows);
            await _db.SaveChangesAsync();

            return Ok(new { message = "User created.", user.Id });
        }

        // ================================================================
        // ADMIN — UPDATE USER
        // ================================================================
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

            if (req.IsAdmin.HasValue)
                user.IsAdmin = req.IsAdmin.Value;

            if (req.IsApproved.HasValue)
                user.IsApproved = req.IsApproved.Value;

            if (req.IsApproved == false)
                await _sessions.RevokeAllForUserAsync(user.Id, "account_disabled");

            // Update app access if provided
            if (req.EnabledApps != null)
            {
                var old = _db.UserAppAccesses.Where(a => a.UserId == id);
                _db.UserAppAccesses.RemoveRange(old);

                var allApps = ValidAppKeys.Concat(new[] { "centraladmin" }).ToArray();
                _db.UserAppAccesses.AddRange(allApps.Select(appKey => new UserAppAccess
                {
                    UserId = id,
                    AppKey = appKey,
                    IsEnabled = req.EnabledApps.Contains(appKey)
                }));
            }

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

            if (user.IsAdmin)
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
            if (!dto.IsApproved)
                await _sessions.RevokeAllForUserAsync(user.Id, "account_disabled");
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

            var user = new User
            {
                Email = request.Email.Trim(),
                Username = request.Username.Trim(),
                FullName = request.FullName.Trim(),
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.Password),
                FieldName = request.FieldName?.Trim(),
                EmployeeId = string.IsNullOrWhiteSpace(request.EmployeeId) ? null : request.EmployeeId.Trim(),
                IsOtpVerified = false,
                IsApproved = true,
                IsPasswordSet = true,
                IsAdmin = request.IsAdmin,
            };

            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            // Save app access rows
            var allApps = ValidAppKeys.Concat(new[] { "centraladmin" }).ToArray();
            var accessRows = allApps.Select(appKey => new UserAppAccess
            {
                UserId = user.Id,
                AppKey = appKey,
                IsEnabled = request.EnabledApps.Contains(appKey)
            });
            _db.UserAppAccesses.AddRange(accessRows);
            await _db.SaveChangesAsync();

            return Ok(new { message = "User created successfully.", userId = user.Id });
        }

        // ================================================================
        // PRIVATE HELPER — Send set-password OTP email
        // ================================================================
        private async Task<bool> SendSetPasswordEmail(User user)
        {
            if (string.IsNullOrWhiteSpace(user.Email))
            {
                _logger.LogWarning("Cannot send set-password email for employee {Id} — no email on record.", user.EmployeeId);
                return false;
            }

            if (user.OTPExpiration.HasValue)
            {
                var otpIssuedAt = user.OTPExpiration.Value - _otpLifetime;
                var resendAllowedAt = otpIssuedAt + _otpResendGuard;
                if (user.OTPExpiration.Value > DateTime.UtcNow && resendAllowedAt > DateTime.UtcNow)
                {
                    _logger.LogInformation("Resend guard active for {Email} — skipping OTP send.", user.Email);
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

        // ================================================================
        // HEALTH CHECK
        // ================================================================
        [HttpGet("health")]
        [AllowAnonymous]
        public async Task<IActionResult> HealthCheck()
        {
            var checks = new Dictionary<string, object>();
            var healthy = true;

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
        // REQUEST APPS (after password set, before approval)
        // ================================================================
        [HttpPost("request-apps")]
        public async Task<IActionResult> RequestApps([FromBody] RequestAppsDto req)
        {

            _logger.LogInformation("request-apps called: email={Email}, apps={Apps}",
       req.Email, string.Join(",", req.RequestedApps ?? []));
            if (string.IsNullOrWhiteSpace(req.Email))
                return BadRequest(new { error = "Email is required." });

            var user = await _db.Users
                .FirstOrDefaultAsync(u => u.Email != null &&
                                           u.Email.ToLower() == req.Email.Trim().ToLower());

            if (user == null)
                return NotFound(new { error = "User not found." });

            var filtered = req.RequestedApps
                .Where(a => ValidAppKeys.Contains(a.ToLower()))
                .ToList();

            foreach (var appKey in filtered)
            {
                // avoid duplicates
                var alreadyExists = await _db.AppAccessRequests
                    .AnyAsync(r => r.UserId == user.Id && r.AppKey == appKey && r.Status == "Pending");

                if (!alreadyExists)
                {
                    _db.AppAccessRequests.Add(new AppAccessRequest
                    {
                        UserId = user.Id,
                        AppKey = appKey,
                        Status = "Pending",
                        RequestedAt = DateTime.UtcNow
                    });
                }
            }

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

            var result = ValidAppKeys.Select(appKey => new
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

            var existing = _db.UserAppAccesses.Where(a => a.UserId == id);
            _db.UserAppAccesses.RemoveRange(existing);

            var allApps = ValidAppKeys.Concat(new[] { "centraladmin" }).ToArray();
            _db.UserAppAccesses.AddRange(allApps.Select(appKey => new UserAppAccess
            {
                UserId = id,
                AppKey = appKey,
                IsEnabled = req.EnabledApps.Contains(appKey)
            }));

            await _db.SaveChangesAsync();
            return Ok(new { message = "App access updated." });
        }

        // ================================================================
        // TEST EMAIL
        // ================================================================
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
                });
            }
        }

        // ================================================================
        // USER — SUBMIT ACCESS REQUEST
        // ================================================================
        [HttpPost("access-requests")]
        public async Task<IActionResult> SubmitAccessRequest([FromBody] SubmitAccessRequestDto req)
        {
            var userId = GetCallerUserId();
            if (userId == null)
                return Unauthorized(new { error = "Invalid token." });

            if (req.AppKeys == null || !req.AppKeys.Any())
                return BadRequest(new { error = "At least one app must be selected." });

            var errors = new List<string>();
            var toInsert = new List<AppAccessRequest>();

            foreach (var rawKey in req.AppKeys)
            {
                var appKey = rawKey.ToLowerInvariant();

                if (!ValidAppKeys.Contains(appKey))
                {
                    errors.Add($"Invalid app key: {rawKey}");
                    continue;
                }

                var alreadyHas = await _db.UserAppAccesses
                    .AnyAsync(a => a.UserId == userId && a.AppKey == appKey && a.IsEnabled);

                if (alreadyHas)
                {
                    errors.Add($"You already have access to {appKey}");
                    continue;
                }

                var existingRequest = await _db.AppAccessRequests
         .FirstOrDefaultAsync(r => r.UserId == userId && r.AppKey == appKey && r.Status == "Pending");

                if (existingRequest != null)
                {
                    // Already pending, just skip silently — don't error
                    continue;
                }

                toInsert.Add(new AppAccessRequest
                {
                    UserId = userId.Value,
                    AppKey = appKey,
                    Reason = req.Reason?.Trim(),
                    Status = "Pending",
                    RequestedAt = DateTime.UtcNow
                });
            }

            if (!toInsert.Any())
                return Ok(new { message = "Requests already pending.", skipped = errors });

            _db.AppAccessRequests.AddRange(toInsert);
            await _db.SaveChangesAsync();

            return Ok(new
            {
                message = "Request submitted successfully",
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
            var userId = GetCallerUserId();
            if (userId == null)
                return Unauthorized(new { error = "Invalid token." });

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
        // ================================================================
        [HttpGet("admin/access-requests")]
        public async Task<IActionResult> GetAllAccessRequests([FromQuery] string status = "Pending")
        {
            // NO admin check — same as all other endpoints in this controller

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
            // NO admin check — remove IsCallerAdmin()
            var adminEmail = GetCallerEmail();

            var request = await _db.AppAccessRequests
                .Include(r => r.User)
                .FirstOrDefaultAsync(r => r.Id == id);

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

            await ProvisionUserInApp(request.AppKey, request.User);

            return Ok(new { message = "Request approved. User will see the app on next login." });
        }


        // ── Private: call individual app to create user ───────────────────
        private async Task ProvisionUserInApp(string appKey, User user)
        {
            var appUrls = new Dictionary<string, string>
    {
        { "plasma",        _config["AppUrls:PlasmaApi"]        ?? "" },
        { "hiring",        _config["AppUrls:HiringApi"]        ?? "" },
        { "travel",        _config["AppUrls:TravelApi"]        ?? "" },
        { "padeye",        _config["AppUrls:PadeyeApi"]        ?? "" },
        { "emailcontacts", _config["AppUrls:EmailContactsApi"] ?? "" },
    };

            if (!appUrls.TryGetValue(appKey, out var baseUrl)
                || string.IsNullOrWhiteSpace(baseUrl))
            {
                _logger.LogWarning("No URL configured for {AppKey} — skipping provision", appKey);
                return;
            }

            try
            {
                var sharedKey = _config["AppKeys:CentralSharedKey"] ?? "";
                using var httpClient = new HttpClient();
                httpClient.DefaultRequestHeaders.Add("X-Central-Key", sharedKey);

                var payload = new
                {
                    email = user.Email,
                    fullName = user.FullName,
                    employeeId = user.EmployeeId,
                };

                var resp = await httpClient.PostAsJsonAsync(
                    $"{baseUrl}/api/users/provision", payload);

                if (resp.IsSuccessStatusCode)
                    _logger.LogInformation("Provisioned {Email} in {App}", user.Email, appKey);
                else
                    _logger.LogWarning("Provision failed for {Email} in {App}: {Status}",
                        user.Email, appKey, resp.StatusCode);
            }
            catch (Exception ex)
            {
                // Never fail the approval just because provision failed
                _logger.LogError(ex, "Exception provisioning {Email} in {App}", user.Email, appKey);
            }
        }
        // ================================================================
        // ADMIN — REJECT REQUEST
        // ================================================================
        [HttpPost("admin/access-requests/{id:int}/reject")]
        public async Task<IActionResult> RejectAccessRequest(int id, [FromBody] RejectAccessRequestDto? req)
        {
            // NO admin check — remove IsCallerAdmin()
            var adminEmail = GetCallerEmail();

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


        // Returns only users who have plasma access enabled
        [HttpGet("app-access/{appKey}")]
        public async Task<IActionResult> GetUsersByAppAccess(string appKey)
        {
            var users = await _db.UserAppAccesses
                .Where(a => a.AppKey.ToLower() == appKey.ToLower()
                         && a.IsEnabled)
                .Join(_db.Users,
                    a => a.UserId,
                    u => u.Id,
                    (a, u) => new
                    {
                        Id = u.Id,
                        Email = u.Email,
                        FullName = u.FullName,
                        Username = u.Username,

                        EmployeeId = u.EmployeeId,
                        IsApproved = u.IsApproved,
                    })
                .Where(u => u.IsApproved)
                .ToListAsync();

            return Ok(users);
        }

    }

}
