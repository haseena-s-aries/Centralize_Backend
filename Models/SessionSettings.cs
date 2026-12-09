namespace CentralAuthApi.Models
{
    /// <summary>Bound from the "Session" configuration section.</summary>
    public class SessionSettings
    {
        /// <summary>Idle period after which an unused session expires. Slides on every refresh.</summary>
        public int SlidingExpirationDays { get; set; } = 30;

        /// <summary>Hard maximum age of a session regardless of activity.</summary>
        public int MaxLifetimeDays { get; set; } = 180;

        /// <summary>Sliding + maximum lifetime when "Remember me" is off (browser-session cookie).</summary>
        public int NonPersistentHours { get; set; } = 12;

        /// <summary>
        /// A just-rotated-out token is still honoured for this long, so a lost
        /// response or two racing tabs do not sign the user out.
        /// </summary>
        public int RotationGraceSeconds { get; set; } = 120;

        public string CookieName { get; set; } = "oneapp_rt";

        /// <summary>Lax (default, web + API on the same site), Strict, or None (cross-site; needs Secure).</summary>
        public string CookieSameSite { get; set; } = "Lax";

        /// <summary>Only sent to /auth/* — the rest of the API never sees it.</summary>
        public string CookiePath { get; set; } = "/auth";

        /// <summary>Optional. Leave empty for a host-only cookie.</summary>
        public string? CookieDomain { get; set; }

        /// <summary>Max sessions (devices) kept per user; oldest are revoked beyond this.</summary>
        public int MaxSessionsPerUser { get; set; } = 10;
    }
}
