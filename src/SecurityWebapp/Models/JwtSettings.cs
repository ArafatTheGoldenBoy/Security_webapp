namespace SecurityWebapp.Models;

public sealed class JwtSettings
{
    public const string SectionName = "Jwt";

    public string Issuer { get; set; } = string.Empty;

    public string Audience { get; set; } = string.Empty;

    public string SigningKey { get; set; } = string.Empty;

    public string ActiveKeyId { get; set; } = "legacy-hs256";

    public string[] AcceptedAlgorithms { get; set; } = [];

    public List<JwtKeyDefinition> KeyRing { get; set; } = [];

    public int AccessTokenMinutes { get; set; } = 60;

    public int RefreshTokenDays { get; set; } = 14;
}
