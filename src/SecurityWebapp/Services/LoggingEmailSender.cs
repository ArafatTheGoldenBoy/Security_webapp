using Microsoft.AspNetCore.Identity.UI.Services;

namespace SecurityWebapp.Services;

public sealed class LoggingEmailSender : IEmailSender
{
    private readonly ILogger<LoggingEmailSender> _logger;

    public LoggingEmailSender(ILogger<LoggingEmailSender> logger)
    {
        _logger = logger;
    }

    public Task SendEmailAsync(string email, string subject, string htmlMessage)
    {
        _logger.LogInformation("Email to {Email}. Subject: {Subject}. Body: {Body}", email, subject, htmlMessage);
        return Task.CompletedTask;
    }
}
