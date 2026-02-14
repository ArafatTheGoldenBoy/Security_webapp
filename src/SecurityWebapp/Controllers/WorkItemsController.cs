using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecurityWebapp.Data;
using SecurityWebapp.Models.Work;
using SecurityWebapp.Security;
using SecurityWebapp.Services;

namespace SecurityWebapp.Controllers;

[Authorize(Policy = AppPolicies.CanAddAndRead)]
public sealed class WorkItemsController : Controller
{
    private readonly ApplicationDbContext _db;
    private readonly AuditLogService _auditLog;

    public WorkItemsController(ApplicationDbContext db, AuditLogService auditLog)
    {
        _db = db;
        _auditLog = auditLog;
    }

    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var items = await _db.WorkItems
            .AsNoTracking()
            .OrderByDescending(item => item.CreatedAt)
            .ToListAsync();

        await _auditLog.RecordAsync(User, "WORKITEM_UI_LIST", "WorkItem", $"Returned {items.Count} records.");
        return View(items);
    }

    [HttpGet]
    public async Task<IActionResult> Details(int id)
    {
        var item = await _db.WorkItems
            .AsNoTracking()
            .FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        await _auditLog.RecordAsync(User, "WORKITEM_UI_READ", "WorkItem", $"Read work item id={id}.");
        return View(item);
    }

    [HttpGet]
    public IActionResult Create()
    {
        return View(new CreateWorkItemRequest());
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Create(CreateWorkItemRequest request)
    {
        if (!ModelState.IsValid)
        {
            return View(request);
        }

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
        await _auditLog.RecordAsync(User, "WORKITEM_UI_CREATE", "WorkItem", $"Created work item id={item.Id}.");

        return RedirectToAction(nameof(Index));
    }

    [Authorize(Policy = AppPolicies.CanModifyAndDelete)]
    [HttpGet]
    public async Task<IActionResult> Edit(int id)
    {
        var item = await _db.WorkItems
            .AsNoTracking()
            .FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        var model = new UpdateWorkItemRequest
        {
            Title = item.Title,
            Description = item.Description
        };

        ViewData["WorkItemId"] = id;
        return View(model);
    }

    [Authorize(Policy = AppPolicies.CanModifyAndDelete)]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Edit(int id, UpdateWorkItemRequest request)
    {
        if (!ModelState.IsValid)
        {
            ViewData["WorkItemId"] = id;
            return View(request);
        }

        var item = await _db.WorkItems.FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        item.Title = request.Title.Trim();
        item.Description = request.Description?.Trim();
        item.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync();
        await _auditLog.RecordAsync(User, "WORKITEM_UI_UPDATE", "WorkItem", $"Updated work item id={id}.");

        return RedirectToAction(nameof(Index));
    }

    [Authorize(Policy = AppPolicies.CanModifyAndDelete)]
    [HttpGet]
    public async Task<IActionResult> Delete(int id)
    {
        var item = await _db.WorkItems
            .AsNoTracking()
            .FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        return View(item);
    }

    [Authorize(Policy = AppPolicies.CanModifyAndDelete)]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteConfirmed(int id)
    {
        var item = await _db.WorkItems.FirstOrDefaultAsync(workItem => workItem.Id == id);
        if (item is null)
        {
            return NotFound();
        }

        _db.WorkItems.Remove(item);
        await _db.SaveChangesAsync();
        await _auditLog.RecordAsync(User, "WORKITEM_UI_DELETE", "WorkItem", $"Deleted work item id={id}.");

        return RedirectToAction(nameof(Index));
    }
}
