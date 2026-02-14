using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.Extensions.Options;
using SecurityWebapp.Models.Audit;
using SecurityWebapp.Models.Security;

namespace SecurityWebapp.Services;

public sealed class SecurityAlertService
{
    private readonly IEmailSender _emailSender;
    private readonly ILogger<SecurityAlertService> _logger;
    private readonly SecurityAlertOptions _options;

    public SecurityAlertService(
        IEmailSender emailSender,
        ILogger<SecurityAlertService> logger,
        IOptions<SecurityAlertOptions> options)
    {
        _emailSender = emailSender;
        _logger = logger;
        _options = options.Value;
    }

    public async Task NotifyAsync(AuditLog log, string subject)
    {
        var recipients = ParseRecipients(_options.Recipients);
        if (recipients.Count == 0)
        {
            _logger.LogWarning("Security alert not sent because no recipients are configured.");
            return;
        }

        var body =
            $"Action: {log.Action}<br/>" +
            $"User: {log.UserName} ({log.UserId})<br/>" +
            $"Target: {log.Target}<br/>" +
            $"Details: {log.Details ?? "-"}<br/>" +
            $"IP: {log.IpAddress ?? "-"}<br/>" +
            $"At: {log.OccurredAt:O}";

        foreach (var recipient in recipients)
        {
            await _emailSender.SendEmailAsync(recipient, subject, body);
        }
    }

    private static List<string> ParseRecipients(string? recipients)
    {
        if (string.IsNullOrWhiteSpace(recipients))
        {
            return [];
        }

        return recipients
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(item => item.Contains('@'))
            .ToList();
    }
}
