using System.ComponentModel.DataAnnotations;

namespace SecurityWebapp.Models.Auth;

public sealed class LoginRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    public string Password { get; set; } = string.Empty;

    public string? TwoFactorCode { get; set; }

    public string? RecoveryCode { get; set; }
}
