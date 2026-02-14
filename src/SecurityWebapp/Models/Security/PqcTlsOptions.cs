namespace SecurityWebapp.Models.Security;

public sealed class PqcTlsOptions
{
    public const string SectionName = "PqcTls";

    public bool EnforceHybridOnForwardedRequests { get; set; }

    public bool RequireForwardedProtoHttps { get; set; } = true;

    public bool AllowBypassInDevelopment { get; set; } = true;

    public string NegotiatedGroupHeader { get; set; } = "X-Tls-Kem";

    public string[] AllowedHybridGroups { get; set; } = ["X25519MLKEM768"];
}
