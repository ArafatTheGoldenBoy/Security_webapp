using System.ComponentModel.DataAnnotations;

namespace SecurityWebapp.Models.Auth;

public sealed class AssignRoleRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Required]
    [RegularExpression("^(Admin|User|Security)$")]
    public string Role { get; set; } = string.Empty;
}
