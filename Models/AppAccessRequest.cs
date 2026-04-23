using CentralAuthApi.Models;
using System.ComponentModel.DataAnnotations.Schema;

[Table("AppAccessRequests")]
public class AppAccessRequest
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public string AppKey { get; set; } = "";
    public string? Reason { get; set; }
    public string Status { get; set; } = "Pending";
    public DateTime RequestedAt { get; set; } = DateTime.UtcNow;
    public DateTime? ReviewedAt { get; set; }
    public string? ReviewedBy { get; set; }

    public virtual User User { get; set; } = null!;
}