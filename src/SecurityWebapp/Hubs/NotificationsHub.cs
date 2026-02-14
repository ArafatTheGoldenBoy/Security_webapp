using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

namespace SecurityWebapp.Hubs;

[Authorize]
public sealed class NotificationsHub : Hub
{
    public async Task SendMessage(string message)
    {
        var user = Context.User?.Identity?.Name ?? "unknown";
        var sentAt = DateTimeOffset.UtcNow;
        await Clients.All.SendAsync("ReceiveMessage", user, message, sentAt);
    }
}
