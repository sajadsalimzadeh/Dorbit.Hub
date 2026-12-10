using Dorbit.Hub.Transport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;

namespace Dorbit.Hub.Hosting;

public sealed record HubClientSettings(string Server, string User, int Port, string ProtectedPassword)
{
    public void Validate()
    {
        if (Port is < 1 or > 65535 || string.IsNullOrWhiteSpace(User) || User.Length > 64 || string.IsNullOrEmpty(ProtectedPassword))
            throw new ArgumentException("Invalid persisted Hub client settings.");
        var uri = new Uri(Server);
        if (uri.UserInfo.Length != 0)
            throw new ArgumentException("Server URI cannot contain credentials.");
        _ = Wire.WebSocketUri(uri, "/");
    }
}

public static class HubClientService
{
    public static WindowsServicePlan Plan(int port)
    {
        var directory = Path.Combine(SecureConfiguration.MachineDirectory, "Hub", "Clients", port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return new(WindowsServices.HubClientName(port), Path.Combine(directory, "bin", "Dorbit.Hub.exe"),
            ["client", "--service-config", Path.Combine(directory, "client.json")], "Dorbit reconnecting port forward; runs before user sign-in.");
    }
    public static async Task InstallAsync(string server, string user, string password, int port, CancellationToken ct)
    {
        WindowsServices.RequireAdministrator();
        var source = WindowsServices.CurrentSingleFile("Dorbit.Hub.exe");
        var plan = Plan(port);
        var file = plan.Arguments[^1];
        SecureConfiguration.EnsurePrivateDirectory(Path.GetDirectoryName(file)!);
        var settings = new HubClientSettings(server, user, port, SecureConfiguration.Protect(password));
        settings.Validate();
        SecureConfiguration.Write(file, settings);
        await WindowsServices.InstallAsync(plan, source, ct);
    }
    public static async Task RunAsync(string configPath, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows service mode requires Windows.");
        var settings = SecureConfiguration.Read<HubClientSettings>(configPath) ?? throw new FileNotFoundException("Hub client service configuration missing.");
        settings.Validate();
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddWindowsService(o => o.ServiceName = WindowsServices.HubClientName(settings.Port));
        builder.Logging.AddFilter<EventLogLoggerProvider>(level => level >= LogLevel.Information);
        builder.Services.AddSingleton(settings);
        builder.Services.AddSingleton(new ClientStatusFile(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(configPath))!, "status.json")));
        builder.Services.AddHostedService<ForwarderWorker>();
        using var host = builder.Build();
        await host.RunAsync(ct);
    }
    private sealed record ClientStatusFile(string Path);
    private sealed class ForwarderWorker(HubClientSettings settings, ClientStatusFile statusFile, ILogger<ForwarderWorker> logger) : BackgroundService
    {
        protected override Task ExecuteAsync(CancellationToken stoppingToken)
        {
            string? address = null;
            var agent = new ProviderAgent(new Uri(settings.Server), settings.User, SecureConfiguration.Unprotect(settings.ProtectedPassword), settings.Port)
            {
                StatusChanged = message =>
                {
                    logger.LogInformation("{ServiceName}: {HubStatus}", WindowsServices.HubClientName(settings.Port), message);
                    if (message.StartsWith("BASE_URL: "))
                        address = message[10..];
                    try
                    {
                        SecureConfiguration.Write(statusFile.Path, new
                        {
                            settings.Port,
                            PublicAddress = address,
                            Message = message,
                            UpdatedAt = DateTimeOffset.UtcNow
                        });
                    }
                    catch (IOException e) { logger.LogWarning(e, "Could not write Hub client status file."); }
                }
            };
            return agent.RunAsync(stoppingToken);
        }
    }
}
