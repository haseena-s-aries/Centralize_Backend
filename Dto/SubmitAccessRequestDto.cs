public class SubmitAccessRequestDto
{
    public List<string> AppKeys { get; set; } = [];
    public string? Reason { get; set; }
}

public class RejectAccessRequestDto
{
    public string? RejectionReason { get; set; }
}