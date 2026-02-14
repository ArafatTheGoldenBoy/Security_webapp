using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using SecurityWebapp.Data;
using SecurityWebapp.Models.Audit;
using SecurityWebapp.Security;

namespace SecurityWebapp.Services;

public sealed class AuditLogService
{
    private readonly ApplicationDbContext _db;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly SecurityAlertService _alertService;

    public AuditLogService(
        ApplicationDbContext db,
        IHttpContextAccessor httpContextAccessor,
        SecurityAlertService alertService)
    {
        _db = db;
        _httpContextAccessor = httpContextAccessor;
        _alertService = alertService;
    }

    public async Task RecordAsync(ClaimsPrincipal principal, string action, string target, string? details = null)
    {
        var userId = principal.FindFirstValue(ClaimTypes.NameIdentifier) ??
                     principal.FindFirstValue("sub") ??
                     "unknown";
        var userName = principal.Identity?.Name ??
                       principal.FindFirstValue(ClaimTypes.Email) ??
                       "unknown";
        var ipAddress = _httpContextAccessor.HttpContext?.Connection.RemoteIpAddress?.ToString();

        var log = new AuditLog
        {
            UserId = userId,
            UserName = userName,
            Action = action,
            Target = target,
            Details = details,
            IpAddress = ipAddress,
            OccurredAt = DateTimeOffset.UtcNow
        };

        _db.AuditLogs.Add(log);
        await _db.SaveChangesAsync();

        if (principal.IsInRole(AppRoles.Admin) || principal.IsInRole(AppRoles.Security) || IsHighRiskAction(action))
        {
            await _alertService.NotifyAsync(log, "Security alert: privileged activity");
        }
    }

    public async Task RecordAsync(string userId, string userName, string action, string target, string? details = null)
    {
        var ipAddress = _httpContextAccessor.HttpContext?.Connection.RemoteIpAddress?.ToString();

        var log = new AuditLog
        {
            UserId = string.IsNullOrWhiteSpace(userId) ? "unknown" : userId,
            UserName = string.IsNullOrWhiteSpace(userName) ? "unknown" : userName,
            Action = action,
            Target = target,
            Details = details,
            IpAddress = ipAddress,
            OccurredAt = DateTimeOffset.UtcNow
        };

        _db.AuditLogs.Add(log);
        await _db.SaveChangesAsync();

        if (IsHighRiskAction(action))
        {
            await _alertService.NotifyAsync(log, "Security alert: privileged activity");
        }
    }

    private static bool IsHighRiskAction(string action)
    {
        return action.StartsWith("WORKITEM_DELETE", StringComparison.OrdinalIgnoreCase) ||
               action.StartsWith("ASSIGN_ROLE", StringComparison.OrdinalIgnoreCase) ||
               action.StartsWith("LOGIN_BLOCKED", StringComparison.OrdinalIgnoreCase) ||
               action.StartsWith("LOGIN_FAILED", StringComparison.OrdinalIgnoreCase);
    }
}
