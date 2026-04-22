namespace CentralAuthApi.Dto
{
    public class ClientLogDto
    {
        public string Level { get; set; } = "ERROR";   // INFO | WARN | ERROR
        public string Message { get; set; } = string.Empty;
        public string? StackTrace { get; set; }
        public string? Url { get; set; }
        public string? UserAgent { get; set; }
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    }
}
