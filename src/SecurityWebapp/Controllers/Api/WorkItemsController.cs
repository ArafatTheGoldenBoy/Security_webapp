using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecurityWebapp.Data;
using SecurityWebapp.Models.Work;
using SecurityWebapp.Security;
using SecurityWebapp.Services;

namespace SecurityWebapp.Controllers.Api;

[ApiController]
[Route("api/[controller]")]
public sealed class WorkItemsController : ControllerBase
{
    private readonly ApplicationDbContext _db;
    private readonly AuditLogService _auditLog;

    public WorkItemsController(ApplicationDbContext db, AuditLogService auditLog)
    {
        _db = db;
        _auditLog = auditLog;
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanAddAndRead)]
    [HttpGet]
    public async Task<IActionResult> List()
    {
        var items = await _db.WorkItems
            .AsNoTracking()
            .OrderByDescending(item => item.CreatedAt)
            .ToListAsync();

        await _auditLog.RecordAsync(User, "WORKITEM_LIST", "WorkItem", $"Returned {items.Count} records.");
        return Ok(items);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanAddAndRead)]
    [HttpGet("{id:int}")]
    public async Task<IActionResult> GetById(int id)
    {
        var item = await _db.WorkItems.AsNoTracking().FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        await _auditLog.RecordAsync(User, "WORKITEM_READ", "WorkItem", $"Read work item id={id}.");
        return Ok(item);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanAddAndRead)]
    [HttpPost]
    public async Task<IActionResult> Create(CreateWorkItemRequest request)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
        var userName = User.Identity?.Name ?? User.FindFirstValue(ClaimTypes.Email);
        if (string.IsNullOrWhiteSpace(userId) || string.IsNullOrWhiteSpace(userName))
        {
            return Unauthorized();
        }

        var item = new WorkItem
        {
            Title = request.Title.Trim(),
            Description = request.Description?.Trim(),
            CreatedByUserId = userId,
            CreatedByUserName = userName,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.WorkItems.Add(item);
        await _db.SaveChangesAsync();
        await _auditLog.RecordAsync(User, "WORKITEM_CREATE", "WorkItem", $"Created work item id={item.Id}.");

        return CreatedAtAction(nameof(GetById), new { id = item.Id }, item);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanModifyAndDelete)]
    [HttpPut("{id:int}")]
    public async Task<IActionResult> Update(int id, UpdateWorkItemRequest request)
    {
        var item = await _db.WorkItems.FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        item.Title = request.Title.Trim();
        item.Description = request.Description?.Trim();
        item.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        await _auditLog.RecordAsync(User, "WORKITEM_UPDATE", "WorkItem", $"Updated work item id={id}.");

        return Ok(item);
    }

    [Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme, Policy = AppPolicies.CanModifyAndDelete)]
    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Delete(int id)
    {
        var item = await _db.WorkItems.FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        _db.WorkItems.Remove(item);
        await _db.SaveChangesAsync();
        await _auditLog.RecordAsync(User, "WORKITEM_DELETE", "WorkItem", $"Deleted work item id={id}.");

        return NoContent();
    }
}
