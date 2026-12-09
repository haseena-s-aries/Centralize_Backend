using System.ComponentModel.DataAnnotations;

namespace CentralAuthApi.Models
{
    public static class ActivityKinds
    {
        public const string Login = "login";           // successful sign-in (server-recorded)
        public const string Visit = "visit";           // opened a module inside the Centralised App
        public const string Foreground = "foreground"; // seconds the app was visible, focused and in use
        public const string Launch = "launch";         // server authorised launching an external app
        public static readonly string[] ClientKinds = { Visit, Foreground };
    }

    /// <summary>
    /// One recorded, verified activity fact. Only the Centralised App's own foreground use is
    /// measured; time spent inside external apps is NOT inferred (only the authorised launch).
    /// </summary>
    public class UserActivityEvent
    {
        public long Id { get; set; }
        public int UserId { get; set; }
        public virtual User User { get; set; } = null!;

        [Required, MaxLength(20)]
        public string Kind { get; set; } = string.Empty;

        /// <summary>App / module key, e.g. "dashboard", "bugreports", "hiring". Null for logins.</summary>
        [MaxLength(60)]
        public string? Module { get; set; }

        /// <summary>Only for Kind = foreground.</summary>
        public int Seconds { get; set; }

        public DateTime OccurredAtUtc { get; set; }
    }
}
