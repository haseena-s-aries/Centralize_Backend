// Controllers/DevDocsController.cs
using CentralAuthApi.Data;
using CentralAuthApi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

namespace CentralAuthApi.Controllers
{
    [ApiController]
    [Route("dev-docs")]
    [Authorize] // All endpoints require a valid JWT
    public class DevDocsController : ControllerBase
    {
        private readonly AuthDbContext _db;
        private readonly ILogger<DevDocsController> _logger;
        private readonly IWebHostEnvironment _env;

        // Max file size: 20 MB
        private const long MaxFileSizeBytes = 20 * 1024 * 1024;

        // Where files are stored on disk
        private string StorageFolder => Path.Combine(_env.ContentRootPath, "DevDocFiles");

        public DevDocsController(
            AuthDbContext db,
            ILogger<DevDocsController> logger,
            IWebHostEnvironment env)
        {
            _db = db;
            _logger = logger;
            _env = env;

            // Ensure storage folder exists
            Directory.CreateDirectory(StorageFolder);
        }

        // ================================================================
        // GET /dev-docs
        // List all docs with optional search/category filter
        // Query params: ?search=jwt&category=Auth
        // ================================================================
        [HttpGet]
        public async Task<IActionResult> GetAll(
            [FromQuery] string? search,
            [FromQuery] string? category)
        {
            var query = _db.DevDocs.AsQueryable();

            if (!string.IsNullOrWhiteSpace(category))
                query = query.Where(d => d.Category.ToLower() == category.Trim().ToLower());

            if (!string.IsNullOrWhiteSpace(search))
            {
                var q = search.Trim().ToLower();
                query = query.Where(d =>
                    d.Title.ToLower().Contains(q) ||
                    (d.Tags != null && d.Tags.ToLower().Contains(q)) ||
                    (d.Description != null && d.Description.ToLower().Contains(q)) ||
                    d.Category.ToLower().Contains(q));
            }

            var docs = await query
                .OrderByDescending(d => d.UploadedAt)
                .Select(d => new
                {
                    d.Id,
                    d.Title,
                    d.Description,
                    d.Category,
                    d.Tags,
                    d.FileType,
                    d.OriginalFileName,
                    d.FileSizeBytes,
                    d.UploaderEmail,
                    d.UploaderName,
                    d.UploaderId,
                    d.UploadedAt,
                })
                .ToListAsync();

            return Ok(docs);
        }

        // ================================================================
        // GET /dev-docs/categories
        // Returns distinct category list for filter UI
        // ================================================================
        [HttpGet("categories")]
        public async Task<IActionResult> GetCategories()
        {
            var cats = await _db.DevDocs
                .Select(d => d.Category)
                .Distinct()
                .OrderBy(c => c)
                .ToListAsync();

            return Ok(cats);
        }

        // ================================================================
        // POST /dev-docs/upload
        // Multipart form upload
        // Form fields: title, description, category, tags, file
        // ================================================================
        [HttpPost("upload")]
        [RequestSizeLimit(25 * 1024 * 1024)] // 25 MB request limit
        public async Task<IActionResult> Upload([FromForm] DevDocUploadRequest req)
        {
            // ── Validate fields ──────────────────────────────────────────
            if (string.IsNullOrWhiteSpace(req.Title))
                return BadRequest(new { error = "Title is required." });

            if (string.IsNullOrWhiteSpace(req.Category))
                return BadRequest(new { error = "Category is required." });

            if (req.File == null || req.File.Length == 0)
                return BadRequest(new { error = "File is required." });

            if (req.File.Length > MaxFileSizeBytes)
                return BadRequest(new { error = "File exceeds 20 MB limit." });

            // ── Determine file type ──────────────────────────────────────
            var ext = Path.GetExtension(req.File.FileName).ToLowerInvariant();
            string fileType;

            if (ext == ".pdf")
                fileType = "pdf";
            else if (ext == ".md" || ext == ".markdown")
                fileType = "markdown";
            else
                return BadRequest(new { error = "Only PDF and Markdown (.md) files are allowed." });

            // ── Extract uploader identity from JWT ───────────────────────
            var uploaderIdStr = User.FindFirstValue(ClaimTypes.NameIdentifier)
                             ?? User.FindFirstValue("sub")
                             ?? "0";
            var uploaderEmail = User.FindFirstValue(ClaimTypes.Email)
                             ?? User.FindFirstValue("email")
                             ?? "unknown";
            var uploaderName = User.FindFirstValue(ClaimTypes.Name)
                            ?? User.FindFirstValue("name")
                            ?? uploaderEmail;

            int.TryParse(uploaderIdStr, out int uploaderId);

            // ── Save file to disk ────────────────────────────────────────
            var storedFileName = $"{Guid.NewGuid()}{ext}";
            var filePath = Path.Combine(StorageFolder, storedFileName);

            await using (var stream = System.IO.File.Create(filePath))
                await req.File.CopyToAsync(stream);

            // ── Save metadata to DB ──────────────────────────────────────
            var doc = new DevDoc
            {
                Title = req.Title.Trim(),
                Description = req.Description?.Trim(),
                Category = req.Category.Trim(),
                Tags = string.IsNullOrWhiteSpace(req.Tags)
                    ? null
                    : string.Join(",", req.Tags
                        .Split(',', StringSplitOptions.RemoveEmptyEntries)
                        .Select(t => t.Trim().ToLower())),
                FileType = fileType,
                StoredFileName = storedFileName,
                OriginalFileName = req.File.FileName,
                FileSizeBytes = req.File.Length,
                UploaderEmail = uploaderEmail,
                UploaderName = uploaderName,
                UploaderId = uploaderId,
                UploadedAt = DateTime.UtcNow,
            };

            _db.DevDocs.Add(doc);
            await _db.SaveChangesAsync();

            _logger.LogInformation(
                "📄 DevDoc uploaded: '{Title}' by {Email} (ID={DocId})",
                doc.Title, uploaderEmail, doc.Id);

            return Ok(new
            {
                message = "Document uploaded successfully.",
                docId = doc.Id,
                title = doc.Title,
                fileType = doc.FileType,
            });
        }

        // ================================================================
        // GET /dev-docs/{id}/download
        // Streams the file back to the client
        // ================================================================
        [HttpGet("{id:int}/download")]
        public async Task<IActionResult> Download(int id)
        {
            var doc = await _db.DevDocs.FindAsync(id);
            if (doc == null)
                return NotFound(new { error = "Document not found." });

            var filePath = Path.Combine(StorageFolder, doc.StoredFileName);
            if (!System.IO.File.Exists(filePath))
                return NotFound(new { error = "File not found on server." });

            var contentType = doc.FileType == "pdf"
                ? "application/pdf"
                : "text/markdown";

            var fileBytes = await System.IO.File.ReadAllBytesAsync(filePath);
            return File(fileBytes, contentType, doc.OriginalFileName);
        }

        // ================================================================
        // DELETE /dev-docs/{id}
        // Only the uploader OR an Admin can delete
        // ================================================================
        [HttpDelete("{id:int}")]
        public async Task<IActionResult> Delete(int id)
        {
            var doc = await _db.DevDocs.FindAsync(id);
            if (doc == null)
                return NotFound(new { error = "Document not found." });

            var uploaderIdStr = User.FindFirstValue(ClaimTypes.NameIdentifier)
                             ?? User.FindFirstValue("sub") ?? "0";
            int.TryParse(uploaderIdStr, out int requesterId);
            var isAdmin = User.IsInRole("Admin");

            if (!isAdmin && doc.UploaderId != requesterId)
                return StatusCode(403, new { error = "You can only delete your own documents." });

            // Delete file from disk
            var filePath = Path.Combine(StorageFolder, doc.StoredFileName);
            if (System.IO.File.Exists(filePath))
                System.IO.File.Delete(filePath);

            _db.DevDocs.Remove(doc);
            await _db.SaveChangesAsync();

            _logger.LogInformation(
                "🗑️ DevDoc deleted: '{Title}' (ID={DocId})", doc.Title, doc.Id);

            return Ok(new { message = "Document deleted.", docId = id });
        }
    }

    // ── Upload Request DTO ───────────────────────────────────────────────────
    public class DevDocUploadRequest
    {
        public string Title { get; set; } = string.Empty;
        public string? Description { get; set; }
        public string Category { get; set; } = string.Empty;

        // Comma-separated e.g. "auth, jwt, login"
        public string? Tags { get; set; }

        public IFormFile? File { get; set; }
    }
}