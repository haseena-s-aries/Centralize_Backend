using CentralAuthApi.Authorization;
using CentralAuthApi.Data;
using CentralAuthApi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

namespace CentralAuthApi.Controllers
{
    /// <summary>Software domain register. Admin only — enforced here, not by the UI.</summary>
    [ApiController]
    [Route("software-domains")]
    [Authorize(Policy = Policies.AdminOnly)]
    public class SoftwareDomainsController : ControllerBase
    {
        public const int ExpiringSoonDays = 30;
        private readonly AuthDbContext _db;
        public SoftwareDomainsController(AuthDbContext db) { _db = db; }

        public static string ComputeStatus(string stored, DateTime? expiry, DateTime todayUtc)
        {
            if (string.Equals(stored, "Inactive", StringComparison.OrdinalIgnoreCase)) return "Inactive";
            if (expiry.HasValue)
            {
                var days = (expiry.Value.Date - todayUtc.Date).Days;
                if (days < 0) return "Expired";
                if (days <= ExpiringSoonDays) return "Expiring Soon";
            }
            return "Active";
        }

        private static object Shape(SoftwareDomain d, DateTime today) => new
        {
            d.Id,
            d.SoftwareName,
            d.DomainUrl,
            storedStatus = d.Status,
            status = ComputeStatus(d.Status, d.ExpiryDate, today),
            expiryDate = d.ExpiryDate?.ToString("yyyy-MM-dd"),
            d.UpdatedAtUtc,
        };

        [HttpGet]
        public async Task<IActionResult> List()
        {
            var today = DateTime.UtcNow;
            var rows = await _db.SoftwareDomains.AsNoTracking().OrderBy(d => d.SoftwareName).ToListAsync();
            return Ok(rows.Select(d => Shape(d, today)));
        }

        [HttpPost]
        public async Task<IActionResult> Create([FromBody] SoftwareDomainDto dto)
        {
            var (ok, error, name, url, status) = Validate(dto);
            if (!ok) return BadRequest(new { error });
            if (await _db.SoftwareDomains.AnyAsync(d => d.DomainUrl == url))
                return Conflict(new { error = "This domain is already registered." });

            var d = new SoftwareDomain
            {
                SoftwareName = name, DomainUrl = url, Status = status,
                ExpiryDate = dto.ExpiryDate?.Date,
                UpdatedByUserId = CallerId(),
            };
            _db.SoftwareDomains.Add(d);
            await _db.SaveChangesAsync();
            return StatusCode(201, Shape(d, DateTime.UtcNow));
        }

        [HttpPut("{id:int}")]
        public async Task<IActionResult> Update(int id, [FromBody] SoftwareDomainDto dto)
        {
            var d = await _db.SoftwareDomains.FindAsync(id);
            if (d == null) return NotFound(new { error = "Domain not found." });
            var (ok, error, name, url, status) = Validate(dto);
            if (!ok) return BadRequest(new { error });
            if (await _db.SoftwareDomains.AnyAsync(x => x.DomainUrl == url && x.Id != id))
                return Conflict(new { error = "This domain is already registered." });

            d.SoftwareName = name; d.DomainUrl = url; d.Status = status;
            d.ExpiryDate = dto.ExpiryDate?.Date;
            d.UpdatedAtUtc = DateTime.UtcNow; d.UpdatedByUserId = CallerId();
            await _db.SaveChangesAsync();
            return Ok(Shape(d, DateTime.UtcNow));
        }

        [HttpDelete("{id:int}")]
        public async Task<IActionResult> Delete(int id)
        {
            var d = await _db.SoftwareDomains.FindAsync(id);
            if (d == null) return NotFound(new { error = "Domain not found." });
            _db.SoftwareDomains.Remove(d);
            await _db.SaveChangesAsync();
            return NoContent();
        }

        private int? CallerId() =>
            int.TryParse(User.FindFirst(ClaimTypes.NameIdentifier)?.Value, out var i) ? i : null;

        public static (bool ok, string error, string name, string url, string status) Validate(SoftwareDomainDto dto)
        {
            var name = dto.SoftwareName?.Trim() ?? "";
            if (name.Length == 0) return (false, "Software name is required.", "", "", "");
            if (name.Length > 150) return (false, "Software name is too long (max 150).", "", "", "");

            var raw = dto.DomainUrl?.Trim() ?? "";
            if (raw.Length == 0) return (false, "Domain URL is required.", "", "", "");
            if (!raw.Contains("://")) raw = "https://" + raw;     // allow "example.com"
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
                || string.IsNullOrEmpty(uri.Host) || !uri.Host.Contains('.') && uri.Host != "localhost"
                || uri.Host.Any(char.IsWhiteSpace) || !string.IsNullOrEmpty(uri.UserInfo))
                return (false, "Enter a valid http(s) domain URL.", "", "", "");
            var url = uri.GetLeftPart(UriPartial.Path);          // scheme + lower-cased host + path (adds the '/')
            if (uri.Query.Length > 1) url += uri.Query;
            if (url.Length > 450) return (false, "Domain URL is too long.", "", "", "");

            var status = string.IsNullOrWhiteSpace(dto.Status) ? "Active" : dto.Status.Trim();
            if (!status.Equals("Active", StringComparison.OrdinalIgnoreCase) && !status.Equals("Inactive", StringComparison.OrdinalIgnoreCase))
                return (false, "Status must be Active or Inactive.", "", "", "");
            status = status.Equals("Inactive", StringComparison.OrdinalIgnoreCase) ? "Inactive" : "Active";

            return (true, "", name, url, status);
        }
    }
}
