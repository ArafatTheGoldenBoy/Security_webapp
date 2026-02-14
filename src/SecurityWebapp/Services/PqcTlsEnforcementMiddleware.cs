using Microsoft.Extensions.Options;
using SecurityWebapp.Models.Security;

namespace SecurityWebapp.Services;

public sealed class PqcTlsEnforcementMiddleware
{
    private readonly RequestDelegate _next;
    private readonly PqcTlsOptions _options;
    private readonly IHostEnvironment _hostEnvironment;
    private readonly ILogger<PqcTlsEnforcementMiddleware> _logger;

    public PqcTlsEnforcementMiddleware(
        RequestDelegate next,
        IOptions<PqcTlsOptions> options,
        IHostEnvironment hostEnvironment,
        ILogger<PqcTlsEnforcementMiddleware> logger)
    {
        _next = next;
        _options = options.Value;
        _hostEnvironment = hostEnvironment;
        _logger = logger;
    }

    public async Task Invoke(HttpContext context)
    {
        var bypassForDevelopment = _hostEnvironment.IsDevelopment() && _options.AllowBypassInDevelopment;
        if (!_options.EnforceHybridOnForwardedRequests || bypassForDevelopment)
        {
            await _next(context);
            return;
        }

        if (_options.RequireForwardedProtoHttps)
        {
            var forwardedProto = context.Request.Headers["X-Forwarded-Proto"].ToString();
            if (!string.Equals(forwardedProto, "https", StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("Blocked request because X-Forwarded-Proto is not https.");
                await RejectAsync(context, StatusCodes.Status426UpgradeRequired, "HTTPS is required via trusted proxy.");
                return;
            }
        }

        var headerName = _options.NegotiatedGroupHeader;
        var negotiatedGroup = context.Request.Headers[headerName].ToString();
        if (string.IsNullOrWhiteSpace(negotiatedGroup))
        {
            _logger.LogWarning("Blocked request because negotiated hybrid group header {HeaderName} was missing.", headerName);
            await RejectAsync(context, StatusCodes.Status403Forbidden, $"Missing required TLS negotiation header '{headerName}'.");
            return;
        }

        var matchedGroup = _options.AllowedHybridGroups
            .Any(group => string.Equals(group, negotiatedGroup, StringComparison.OrdinalIgnoreCase));
        if (!matchedGroup)
        {
            _logger.LogWarning("Blocked request because negotiated TLS group '{Group}' is not allowed.", negotiatedGroup);
            await RejectAsync(context, StatusCodes.Status403Forbidden, "TLS hybrid group is not allowed.");
            return;
        }

        context.Response.Headers["X-PQC-TLS-Group"] = negotiatedGroup;
        await _next(context);
    }

    private static async Task RejectAsync(HttpContext context, int statusCode, string message)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsJsonAsync(new
        {
            error = "pqc_tls_requirement_failed",
            message
        });
    }
}
