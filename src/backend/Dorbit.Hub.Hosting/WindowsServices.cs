using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

namespace Dorbit.Hub.Hosting;

public sealed record WindowsServicePlan(string Name, string Executable, string[] Arguments, string Description)
{
    public string ImagePath => string.Join(" ", new[] { Executable }.Concat(Arguments).Select(WindowsServices.QuoteArgument));
}

public static class WindowsServices
{
    public static string HubClientName(int port)
    {
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port));
        return $"Dorbit.Hub.Client-{port}";
    }
    public static string QuoteArgument(string value)
    {
        var result = new StringBuilder("\"");
        var slashes = 0;
        foreach (var c in value)
        {
            if (c == '\\')
            {
                slashes++;
                continue;
            }
            result.Append('\\', c == '"' ? slashes * 2 + 1 : slashes);
            result.Append(c);
            slashes = 0;
        }
        return result.Append('\\', slashes * 2).Append('"').ToString();
    }
    public static void RequireAdministrator()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows startup services are available on Windows only.");
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Run this command as Administrator to install or manage the Windows service.");
    }
    public static bool Installed(string name) => Status(name) is not null;
    public static bool Running(string name) => Status(name) == "Running";
    public static string? Status(string name)
    {
        if (!OperatingSystem.IsWindows())
            return null;
        try
        {
            using var service = new ServiceController(name);
            return service.Status.ToString();
        }
        catch (InvalidOperationException e) when (e.InnerException is System.ComponentModel.Win32Exception { NativeErrorCode: 1060 }) { return null; }
    }
    [UnconditionalSuppressMessage("SingleFile", "IL3000", Justification = "Startup installation deliberately requires a published single-file application.")]
    public static string CurrentSingleFile(string expectedName)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows only.");
        var executable = Environment.ProcessPath;
        if (executable is null || !Path.GetFileName(executable).Equals(expectedName, StringComparison.OrdinalIgnoreCase)
            || System.Reflection.Assembly.GetEntryAssembly()?.Location.Length != 0)
            throw new InvalidOperationException("Install startup from the compact, published single-file executable, not dotnet run or a development build.");
        return executable;
    }
    public static async Task InstallAsync(WindowsServicePlan plan, string sourceExecutable, CancellationToken ct)
    {
        RequireAdministrator();
        await StopAsync(plan.Name, ct);
        SecureConfiguration.EnsurePrivateDirectory(Path.GetDirectoryName(plan.Executable)!);
        if (!Path.GetFullPath(sourceExecutable).Equals(Path.GetFullPath(plan.Executable), StringComparison.OrdinalIgnoreCase))
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Copy(sourceExecutable, plan.Executable, true);
                    break;
                }
                catch (IOException) when (attempt < 30) { await Task.Delay(100, ct); }
            }
        }
        SecureConfiguration.ProtectFile(plan.Executable);
        var command = Installed(plan.Name) ? "config" : "create";
        await ScAsync([command, plan.Name, "binPath=", plan.ImagePath, "start=", "auto", "obj=", "LocalSystem", "DisplayName=", plan.Name], ct);
        if (OperatingSystem.IsWindows())
        {
            var cache = Path.Combine(Path.GetDirectoryName(plan.Executable)!, "bundle-cache");
            SecureConfiguration.EnsurePrivateDirectory(cache);
            using var serviceKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{plan.Name}", true)
                ?? throw new IOException("Created Windows service registry key is missing.");
            var existing = serviceKey.GetValue("Environment") as string[] ?? [];
            serviceKey.SetValue("Environment", existing.Where(v => !v.StartsWith("DOTNET_BUNDLE_EXTRACT_BASE_DIR=", StringComparison.OrdinalIgnoreCase))
                .Append("DOTNET_BUNDLE_EXTRACT_BASE_DIR=" + cache).ToArray(), RegistryValueKind.MultiString);
        }
        await ScAsync(["description", plan.Name, plan.Description], ct);
        await ScAsync(["failure", plan.Name, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/30000"], ct);
        await StartAsync(plan.Name, ct);
    }
    public static async Task StartAsync(string name, CancellationToken ct)
    {
        RequireAdministrator();
        if (!OperatingSystem.IsWindows())
            return;
        using var service = new ServiceController(name);
        if (service.Status == ServiceControllerStatus.Running)
            return;
        if (service.Status == ServiceControllerStatus.StopPending)
            await WaitAsync(service, ServiceControllerStatus.Stopped, ct);
        service.Start();
        await WaitAsync(service, ServiceControllerStatus.Running, ct);
    }
    public static async Task StopAsync(string name, CancellationToken ct)
    {
        RequireAdministrator();
        if (!OperatingSystem.IsWindows() || !Installed(name))
            return;
        using var service = new ServiceController(name);
        if (service.Status == ServiceControllerStatus.Stopped)
            return;
        if (service.Status != ServiceControllerStatus.StopPending)
            service.Stop();
        await WaitAsync(service, ServiceControllerStatus.Stopped, ct);
    }
    public static async Task RemoveAsync(string name, CancellationToken ct)
    {
        RequireAdministrator();
        if (!Installed(name))
            return;
        await StopAsync(name, ct);
        await ScAsync(["delete", name], ct);
    }
    [SupportedOSPlatform("windows")]
    private static async Task WaitAsync(ServiceController service, ServiceControllerStatus expected, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        while (service.Status != expected)
        {
            await Task.Delay(200, timeout.Token);
            service.Refresh();
        }
    }
    private static async Task ScAsync(IEnumerable<string> args, CancellationToken ct)
    {
        var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "sc.exe");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args)
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException("Cannot start Windows service manager.");
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var error = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        var text = await output;
        var errors = await error;
        if (process.ExitCode != 0)
            throw new IOException($"Windows service manager failed ({process.ExitCode}): {text} {errors}");
    }
}
