namespace SecurityWebapp.Models.Security;

public sealed class CryptoRuntimeStatusViewModel
{
    public DateTimeOffset ObservedAt { get; set; }

    public string ActiveJwtKeyId { get; set; } = string.Empty;

    public string[] AcceptedJwtAlgorithms { get; set; } = [];

    public bool PqcEnforcementConfigured { get; set; }

    public bool PqcEnforcementEffective { get; set; }

    public bool RequireForwardedProtoHttps { get; set; }

    public bool AllowBypassInDevelopment { get; set; }

    public string NegotiatedGroupHeader { get; set; } = string.Empty;

    public string[] AllowedHybridGroups { get; set; } = [];

    public string NegotiatedGroupValue { get; set; } = string.Empty;

    public bool IsNegotiatedGroupAllowed { get; set; }

    public string ForwardedProtoValue { get; set; } = string.Empty;

    public bool IsForwardedProtoHttps { get; set; }

    public string RequestScheme { get; set; } = string.Empty;

    public bool IsRequestHttps { get; set; }
}
