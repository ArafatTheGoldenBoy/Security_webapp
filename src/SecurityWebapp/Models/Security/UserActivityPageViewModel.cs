namespace SecurityWebapp.Models.Security;

public sealed class UserActivityPageViewModel
{
    public int Hours { get; set; }

    public string? SelectedUserId { get; set; }

    public string SelectedUserName { get; set; } = "All users";

    public IReadOnlyList<UserActivitySummaryViewModel> Users { get; set; } = Array.Empty<UserActivitySummaryViewModel>();

    public IReadOnlyList<UserActivityLogViewModel> RecentActions { get; set; } = Array.Empty<UserActivityLogViewModel>();
}
