namespace SecurityWebapp.Models;

public sealed class JwtKeyDefinition
{
    public string KeyId { get; set; } = string.Empty;

    public string Secret { get; set; } = string.Empty;

    public string Algorithm { get; set; } = "HS256";

    public bool IsActive { get; set; }
}
