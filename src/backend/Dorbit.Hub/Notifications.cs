using System.Net;
using System.Net.Http.Headers;
using System.Net.Mail;
using System.Text.Json;

namespace Dorbit.Hub;

public sealed class NotificationOptions
{
    public SmsProviderOptions Melipayamak { get; set; } = new();
    public SmsProviderOptions Kavenegar { get; set; } = new();
    public SmtpOptions Smtp { get; set; } = new();
    public SendGridOptions SendGrid { get; set; } = new();
}
public class ProviderOptions
{
    public bool Enabled
    {
        get; set;
    }
    public int Priority
    {
        get; set;
    }
}
public sealed class SmsProviderOptions : ProviderOptions
{
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string ApiKey { get; set; } = "";
    public Dictionary<string, string> Templates { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}
public sealed class SmtpOptions : ProviderOptions
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    public bool EnableSsl { get; set; } = true;
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string From { get; set; } = "";
}
public sealed class SendGridOptions : ProviderOptions
{
    public string ApiKey { get; set; } = "";
    public string From { get; set; } = "";
}
public interface INotificationProvider
{
    string Name
    {
        get;
    }
    bool Enabled
    {
        get;
    }
    bool Configured
    {
        get;
    }
    int Priority
    {
        get;
    }
}
public interface ISmsProvider : INotificationProvider
{
    Task SendAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct);
}
public interface IEmailProvider : INotificationProvider
{
    Task SendAsync(string email, string subject, string text, string? html, CancellationToken ct);
}
public interface INotificationService
{
    Task SendSmsAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct);
    Task SendEmailAsync(string email, string subject, string text, string? html, CancellationToken ct);
}

public sealed class NotificationService(IEnumerable<ISmsProvider> sms, IEnumerable<IEmailProvider> email, ILogger<NotificationService> logger) : INotificationService
{
    public Task SendSmsAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct) =>
        SendAsync(sms, p => p.SendAsync(mobile, template, args, ct), ct);
    public Task SendEmailAsync(string recipient, string subject, string text, string? html, CancellationToken ct) =>
        SendAsync(email, p => p.SendAsync(recipient, subject, text, html, ct), ct);

    private async Task SendAsync<T>(IEnumerable<T> providers, Func<T, Task> send, CancellationToken ct) where T : INotificationProvider
    {
        foreach (var provider in providers.Where(p => p.Enabled && p.Configured).OrderBy(p => p.Priority))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                await send(provider);
                logger.LogInformation("Notification accepted by {Provider}", provider.Name);
                return;
            }
            catch (Exception exception) when (exception is HttpRequestException or JsonException or IOException or SmtpException or TimeoutException or TaskCanceledException or NotificationException)
            {
                ct.ThrowIfCancellationRequested();
                // Provider exceptions and response bodies may contain credentials, OTPs or recipient details.
                logger.LogWarning("Notification provider {Provider} failed ({Failure}); trying the next provider", provider.Name, exception.GetType().Name);
            }
        }
        throw new NotificationException("No configured notification provider could accept the message.");
    }

    public void WarnConfiguration()
    {
        foreach (var provider in sms.Cast<INotificationProvider>().Concat(email))
            if (provider.Enabled && !provider.Configured)
                logger.LogWarning("Notification provider {Provider} is enabled but its credentials, sender or otp template are incomplete", provider.Name);
        if (!sms.Any(p => p.Enabled && p.Configured))
            logger.LogWarning("SMS is not configured; mobile verification and SMS recovery are unavailable.");
        if (!email.Any(p => p.Enabled && p.Configured))
            logger.LogWarning("Email is not configured; email verification and email recovery are unavailable.");
    }
}
public sealed class NotificationException(string message) : Exception(message);

public sealed class MelipayamakProvider(NotificationOptions settings, HttpClient http) : ISmsProvider
{
    private readonly SmsProviderOptions options = settings.Melipayamak;
    public string Name => "Melipayamak";
    public bool Enabled => options.Enabled;
    public int Priority => options.Priority;
    public bool Configured => !string.IsNullOrWhiteSpace(options.Username) && !string.IsNullOrWhiteSpace(options.Password)
        && options.Templates.TryGetValue("otp", out var id) && long.TryParse(id, out var number) && number > 0;
    public async Task SendAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct)
    {
        if (!options.Templates.TryGetValue(template, out var id) || !long.TryParse(id, out var number) || number <= 0 ||
            args.Any(a => a.Contains(';')))
            throw new NotificationException("Invalid SMS template or arguments.");
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = options.Username,
            ["password"] = options.Password,
            ["to"] = mobile,
            ["bodyId"] = id,
            ["text"] = string.Join(";", args)
        });
        using var response = await http.PostAsync("https://rest.payamak-panel.com/api/SendSMS/BaseServiceNumber", content, ct);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var root = json.RootElement;
        if (!root.TryGetProperty("RetStatus", out var status) || !int.TryParse(status.ToString(), out var statusCode) || statusCode != 1 ||
            !root.TryGetProperty("Value", out var value) || !long.TryParse(value.ToString(), out var receipt) || receipt <= 0)
            throw new NotificationException("SMS provider rejected the message.");
    }
}

public sealed class KavenegarProvider(NotificationOptions settings, HttpClient http) : ISmsProvider
{
    private readonly SmsProviderOptions options = settings.Kavenegar;
    public string Name => "Kavenegar";
    public bool Enabled => options.Enabled;
    public int Priority => options.Priority;
    public bool Configured => !string.IsNullOrWhiteSpace(options.ApiKey)
        && options.Templates.TryGetValue("otp", out var id) && !string.IsNullOrWhiteSpace(id);
    public async Task SendAsync(string mobile, string template, IReadOnlyList<string> args, CancellationToken ct)
    {
        if (!options.Templates.TryGetValue(template, out var id) || args.Count is < 1 or > 5)
            throw new NotificationException("Invalid SMS template or argument count.");
        var values = new Dictionary<string, string> { ["receptor"] = mobile, ["template"] = id };
        string[] names = ["token", "token2", "token3", "token10", "token20"];
        for (var i = 0; i < args.Count; i++)
            values[names[i]] = args[i];
        using var content = new FormUrlEncodedContent(values);
        using var response = await http.PostAsync($"https://api.kavenegar.com/v1/{Uri.EscapeDataString(options.ApiKey)}/verify/lookup.json", content, ct);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        if (!json.RootElement.TryGetProperty("return", out var result) ||
            !result.TryGetProperty("status", out var status) || !int.TryParse(status.ToString(), out var statusCode) || statusCode != 200)
            throw new NotificationException("SMS provider rejected the message.");
    }
}

public sealed class SmtpProvider(NotificationOptions settings) : IEmailProvider
{
    private readonly SmtpOptions options = settings.Smtp;
    public string Name => "SMTP";
    public bool Enabled => options.Enabled;
    public int Priority => options.Priority;
    public bool Configured => !string.IsNullOrWhiteSpace(options.Host) && MailAddress.TryCreate(options.From, out _) && options.Port is > 0 and <= 65535;
    public async Task SendAsync(string email, string subject, string text, string? html, CancellationToken ct)
    {
        using var client = new SmtpClient(options.Host, options.Port)
        {
            EnableSsl = options.EnableSsl,
            UseDefaultCredentials = false,
            Credentials = string.IsNullOrEmpty(options.Username) ? null : new NetworkCredential(options.Username, options.Password)
        };
        using var message = new MailMessage(options.From, email, subject, text);
        if (html is not null)
            message.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(html, null, "text/html"));
        await client.SendMailAsync(message, ct).WaitAsync(TimeSpan.FromSeconds(15), ct);
    }
}

public sealed class SendGridProvider(NotificationOptions settings, HttpClient http) : IEmailProvider
{
    private readonly SendGridOptions options = settings.SendGrid;
    public string Name => "SendGrid";
    public bool Enabled => options.Enabled;
    public int Priority => options.Priority;
    public bool Configured => !string.IsNullOrWhiteSpace(options.ApiKey) && MailAddress.TryCreate(options.From, out _);
    public async Task SendAsync(string email, string subject, string text, string? html, CancellationToken ct)
    {
        var content = new List<object> { new { type = "text/plain", value = text } };
        if (html is not null)
            content.Add(new
            {
                type = "text/html",
                value = html
            });
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.sendgrid.com/v3/mail/send")
        {
            Content = JsonContent.Create(new { personalizations = new[] { new { to = new[] { new { email } } } }, from = new { email = options.From }, subject, content })
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", options.ApiKey);
        using var response = await http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }
}
