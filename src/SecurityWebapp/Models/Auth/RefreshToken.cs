using System.ComponentModel.DataAnnotations;

namespace SecurityWebapp.Models.Auth;

public sealed class RefreshToken
{
    public Guid Id { get; set; }

    [Required]
    [MaxLength(450)]
    public string UserId { get; set; } = string.Empty;

    [Required]
    [MaxLength(128)]
    public string TokenHash { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public Guid? ReplacedByTokenId { get; set; }

    [MaxLength(64)]
    public string? CreatedByIp { get; set; }

    [MaxLength(64)]
    public string? RevokedByIp { get; set; }

    [MaxLength(300)]
    public string? ReasonRevoked { get; set; }
}
