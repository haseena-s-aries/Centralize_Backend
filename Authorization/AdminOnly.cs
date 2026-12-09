using System.Security.Claims;
using CentralAuthApi.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;

namespace CentralAuthApi.Authorization
{
    public class AdminRequirement : IAuthorizationRequirement { }

    /// <summary>
    /// Admin = token says admin AND the user is still an approved admin in the database
    /// (so demoting/disabling someone takes effect immediately, not when the token expires).
    /// The local test account never satisfies this: it is answered by LocalTestIsolationMiddleware.
    /// </summary>
    public class AdminHandler : AuthorizationHandler<AdminRequirement>
    {
        private readonly AuthDbContext _db;
        public AdminHandler(AuthDbContext db) { _db = db; }

        protected override async Task HandleRequirementAsync(AuthorizationHandlerContext ctx, AdminRequirement req)
        {
            var user = ctx.User;
            if (user.Identity?.IsAuthenticated != true) return;
            if (user.FindFirst("local_test")?.Value == "true") return;
            if (!string.Equals(user.FindFirst("is_admin")?.Value, "true", StringComparison.OrdinalIgnoreCase)) return;
            if (!int.TryParse(user.FindFirst(ClaimTypes.NameIdentifier)?.Value
                              ?? user.FindFirst("nameid")?.Value
                              ?? user.FindFirst("sub")?.Value, out var id)) return;

            if (await _db.Users.AsNoTracking().AnyAsync(u => u.Id == id && u.IsAdmin && u.IsApproved))
                ctx.Succeed(req);
        }
    }

    public static class Policies
    {
        public const string AdminOnly = "AdminOnly";
    }
}
