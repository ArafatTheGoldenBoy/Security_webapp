namespace SecurityWebapp.Models.Security;

public sealed class UserActivitySummaryViewModel
{
    public string UserId { get; set; } = string.Empty;

    public string UserName { get; set; } = string.Empty;

    public int TotalActions { get; set; }

    public DateTimeOffset LastActionAt { get; set; }
}
