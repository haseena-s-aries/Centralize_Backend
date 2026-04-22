    // CentralAuthApi/Controllers/RolesController.cs
    using Microsoft.AspNetCore.Mvc;

    [ApiController]
    [Route("auth")]
    public class RolesController : ControllerBase
    {
        [HttpGet("roles")]
        public IActionResult GetRoles()
        {
            return Ok(RoleService.AllowedRoles);
        }
    }
