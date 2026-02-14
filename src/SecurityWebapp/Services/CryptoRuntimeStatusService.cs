using Microsoft.Extensions.Options;
using SecurityWebapp.Models.Security;

namespace SecurityWebapp.Services;

public sealed class CryptoRuntimeStatusService
{
    private readonly JwtKeyMaterial _jwtKeyMaterial;
    private readonly PqcTlsOptions _pqcTlsOptions;
    private readonly IHostEnvironment _hostEnvironment;

    public CryptoRuntimeStatusService(
        JwtKeyMaterial jwtKeyMaterial,
        IOptions<PqcTlsOptions> pqcTlsOptions,
        IHostEnvironment hostEnvironment)
    {
        _jwtKeyMaterial = jwtKeyMaterial;
        _pqcTlsOptions = pqcTlsOptions.Value;
        _hostEnvironment = hostEnvironment;
    }

    public CryptoRuntimeStatusViewModel Build(HttpContext httpContext)
    {
        var negotiatedGroupHeader = string.IsNullOrWhiteSpace(_pqcTlsOptions.NegotiatedGroupHeader)
            ? "X-Tls-Kem"
            : _pqcTlsOptions.NegotiatedGroupHeader.Trim();

        var negotiatedGroupValue = httpContext.Request.Headers[negotiatedGroupHeader].ToString();
        var forwardedProto = httpContext.Request.Headers["X-Forwarded-Proto"].ToString();
        var isNegotiatedGroupAllowed = !string.IsNullOrWhiteSpace(negotiatedGroupValue) &&
                                       _pqcTlsOptions.AllowedHybridGroups.Any(group =>
                                           string.Equals(group, negotiatedGroupValue, StringComparison.OrdinalIgnoreCase));
        var isForwardedProtoHttps = string.Equals(forwardedProto, "https", StringComparison.OrdinalIgnoreCase);
        var pqcEnforcementEffective = _pqcTlsOptions.EnforceHybridOnForwardedRequests &&
                                      !(_hostEnvironment.IsDevelopment() && _pqcTlsOptions.AllowBypassInDevelopment);

        return new CryptoRuntimeStatusViewModel
        {
            ObservedAt = DateTimeOffset.UtcNow,
            ActiveJwtKeyId = _jwtKeyMaterial.ActiveKeyId,
            AcceptedJwtAlgorithms = _jwtKeyMaterial.AcceptedAlgorithms.ToArray(),
            PqcEnforcementConfigured = _pqcTlsOptions.EnforceHybridOnForwardedRequests,
            PqcEnforcementEffective = pqcEnforcementEffective,
            RequireForwardedProtoHttps = _pqcTlsOptions.RequireForwardedProtoHttps,
            AllowBypassInDevelopment = _pqcTlsOptions.AllowBypassInDevelopment,
            NegotiatedGroupHeader = negotiatedGroupHeader,
            AllowedHybridGroups = _pqcTlsOptions.AllowedHybridGroups,
            NegotiatedGroupValue = negotiatedGroupValue,
            IsNegotiatedGroupAllowed = isNegotiatedGroupAllowed,
            ForwardedProtoValue = forwardedProto,
            IsForwardedProtoHttps = isForwardedProtoHttps,
            RequestScheme = httpContext.Request.Scheme,
            IsRequestHttps = httpContext.Request.IsHttps
        };
    }
}
