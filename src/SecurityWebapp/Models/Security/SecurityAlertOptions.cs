namespace SecurityWebapp.Models.Security;

public sealed class SecurityAlertOptions
{
    public const string SectionName = "SecurityAlerts";

    public string Recipients { get; set; } = string.Empty;
}
