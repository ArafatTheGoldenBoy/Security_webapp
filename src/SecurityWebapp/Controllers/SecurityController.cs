using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecurityWebapp.Data;
using SecurityWebapp.Models.Security;
using SecurityWebapp.Security;
using SecurityWebapp.Services;

namespace SecurityWebapp.Controllers;

[Authorize(Policy = AppPolicies.CanViewAudit)]
public sealed class SecurityController : Controller
{
    private readonly ApplicationDbContext _db;
    private readonly AuditLogService _auditLog;
    private readonly CryptoRuntimeStatusService _cryptoRuntimeStatusService;

    public SecurityController(
        ApplicationDbContext db,
        AuditLogService auditLog,
        CryptoRuntimeStatusService cryptoRuntimeStatusService)
    {
        _db = db;
        _auditLog = auditLog;
        _cryptoRuntimeStatusService = cryptoRuntimeStatusService;
    }

    [HttpGet]
    public async Task<IActionResult> UserActivity([FromQuery] int hours = 24, [FromQuery] string? userId = null)
    {
        var boundedHours = Math.Clamp(hours, 1, 168);
        var from = DateTimeOffset.UtcNow.AddHours(-boundedHours);
        var selectedUserId = string.IsNullOrWhiteSpace(userId) ? null : userId;

        var baseQuery = _db.AuditLogs
            .AsNoTracking()
            .Where(log => log.OccurredAt >= from);

        var users = await baseQuery
            .GroupBy(log => new { log.UserId, log.UserName })
            .Select(group => new UserActivitySummaryViewModel
            {
                UserId = group.Key.UserId,
                UserName = group.Key.UserName,
                TotalActions = group.Count(),
                LastActionAt = group.Max(entry => entry.OccurredAt)
            })
            .OrderByDescending(item => item.LastActionAt)
            .ToListAsync();

        if (!string.IsNullOrWhiteSpace(selectedUserId) && users.All(user => user.UserId != selectedUserId))
        {
            selectedUserId = null;
        }

        var actionsQuery = baseQuery.OrderByDescending(log => log.OccurredAt);
        if (!string.IsNullOrWhiteSpace(selectedUserId))
        {
            actionsQuery = actionsQuery
                .Where(log => log.UserId == selectedUserId)
                .OrderByDescending(log => log.OccurredAt);
        }

        var recentActions = await actionsQuery
            .Take(300)
            .Select(log => new UserActivityLogViewModel
            {
                Id = log.Id,
                UserId = log.UserId,
                UserName = log.UserName,
                Action = log.Action,
                Target = log.Target,
                Details = log.Details,
                IpAddress = log.IpAddress,
                OccurredAt = log.OccurredAt
            })
            .ToListAsync();

        var selectedUserName = users.FirstOrDefault(user => user.UserId == selectedUserId)?.UserName ?? "All users";

        var model = new UserActivityPageViewModel
        {
            Hours = boundedHours,
            SelectedUserId = selectedUserId,
            SelectedUserName = selectedUserName,
            Users = users,
            RecentActions = recentActions
        };

        return View(model);
    }

    [HttpGet]
    public async Task<IActionResult> CryptoRuntime()
    {
        var model = _cryptoRuntimeStatusService.Build(HttpContext);
        await _auditLog.RecordAsync(User, "UI_VIEW_CRYPTO_RUNTIME", "Security");
        return View(model);
    }
}
