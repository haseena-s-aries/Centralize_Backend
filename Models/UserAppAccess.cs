using CentralAuthApi.Models;
using System.ComponentModel.DataAnnotations.Schema;

[Table("UserAppAccess")]
public class UserAppAccess
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public string AppKey { get; set; } = "";
    public bool IsEnabled { get; set; }

    public virtual User User { get; set; } = null!;
}