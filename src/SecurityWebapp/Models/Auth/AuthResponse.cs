namespace SecurityWebapp.Models.Auth;

public sealed class AuthResponse
{
    public string AccessToken { get; set; } = string.Empty;

    public DateTimeOffset ExpiresAt { get; set; }

    public string UserName { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string[] Roles { get; set; } = Array.Empty<string>();

    public DateTimeOffset RefreshTokenExpiresAt { get; set; }
}
