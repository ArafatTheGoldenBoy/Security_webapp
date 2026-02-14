namespace SecurityWebapp.Models.Auth;

public sealed class UserInfoResponse
{
    public string UserId { get; set; } = string.Empty;

    public string UserName { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string[] Roles { get; set; } = Array.Empty<string>();
}
