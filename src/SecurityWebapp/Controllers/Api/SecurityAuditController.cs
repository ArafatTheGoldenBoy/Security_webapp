using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecurityWebapp.Data;
using SecurityWebapp.Models.Security;
using SecurityWebapp.Security;
using SecurityWebapp.Services;

namespace SecurityWebapp.Controllers.Api;

[ApiController]
[Route("api/[controller]")]
public sealed class SecurityAuditController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly AuditLogService _auditLog;
    private readonly CryptoRuntimeStatusService _cryptoRuntimeStatusService;

    public SecurityAuditController(
        ApplicationDbContext db,
        AuditLogService auditLog,
        CryptoRuntimeStatusService cryptoRuntimeStatusService)
    {
        _db = db;
        _auditLog = auditLog;
        _cryptoRuntimeStatusService = cryptoRuntimeStatusService;
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanViewAudit)]
    [HttpGet("recent")]
    public async Task<IActionResult> Recent([FromQuery] int take = 50, [FromQuery] string? userId = null)
    {
        var boundedTake = Math.Clamp(take, 1, 200);
        var query = _db.AuditLogs.AsNoTracking().OrderByDescending(log => log.OccurredAt);

        if (!string.IsNullOrWhiteSpace(userId))
        {
            query = query.Where(log => log.UserId == userId).OrderByDescending(log => log.OccurredAt);
        }

        var logs = await query
            .Take(boundedTake)
            .Select(log => new
            {
                log.Id,
                log.UserId,
                log.UserName,
                log.Action,
                log.Target,
                log.Details,
                log.IpAddress,
                log.OccurredAt
            })
            .ToListAsync();

        await _auditLog.RecordAsync(User, "AUDIT_READ_RECENT", "AuditLog", $"take={boundedTake}, userId={userId ?? "all"}");
        return Ok(logs);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanViewAudit)]
    [HttpGet("recent-by-user")]
    public async Task<IActionResult> RecentByUser([FromQuery] int hours = 24)
    {
        var boundedHours = Math.Clamp(hours, 1, 168);
        var from = DateTimeOffset.UtcNow.AddHours(-boundedHours);

        var data = await _db.AuditLogs
            .AsNoTracking()
            .Where(log => log.OccurredAt >= from)
            .GroupBy(log => new { log.UserId, log.UserName })
            .Select(group => new
            {
                group.Key.UserId,
                group.Key.UserName,
                TotalActions = group.Count(),
                LastActionAt = group.Max(entry => entry.OccurredAt),
                LastAction = group.OrderByDescending(entry => entry.OccurredAt).Select(entry => entry.Action).FirstOrDefault()
            })
            .OrderByDescending(item => item.LastActionAt)
            .ToListAsync();

        await _auditLog.RecordAsync(User, "AUDIT_READ_USERS", "AuditLog", $"hours={boundedHours}");
        return Ok(data);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanViewAudit)]
    [HttpGet("runtime-crypto")]
    public async Task<ActionResult<CryptoRuntimeStatusViewModel>> RuntimeCrypto()
    {
        var model = _cryptoRuntimeStatusService.Build(HttpContext);
        await _auditLog.RecordAsync(User, "AUDIT_READ_CRYPTO_RUNTIME", "Security");
        return Ok(model);
    }
}
