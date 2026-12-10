using Dorbit.Hub;
using Dorbit.Hub.Hosting;
using Microsoft.Extensions.DependencyInjection;
internal static class HubStartupChecks
{
    public static async Task RunAsync(Action<bool, string> check, CancellationToken ct)
    {
        var parsed = HubArguments.Parse(["client", "--server", "https://hub.example.com", "--user", "alice", "--port", "5000", "--startup"]);
        check(parsed.Mode == "client" && parsed.Options["startup"] == "true" && parsed.Options["port"] == "5000", "New client grammar supports --startup without listen");
        check(HubArguments.Parse(["client", "--remove-startup", "--port", "5000"]).Options.Count == 2, "Startup removal needs only the port");
        foreach (var args in new[]
        {
            new[] { "client", "listen", "--port", "5000" }, new[] { "client", "--startup", "--remove-startup", "--port", "5000" },
            new[] { "client", "--port", "5000", "--port", "5001" }, new[] { "server", "start", "--startup" }
        })
        {
            var rejected = false;
            try
            {
                HubArguments.Parse(args);
            }
            catch (ArgumentException) { rejected = true; }
            check(rejected, "CLI rejects invalid startup syntax: " + string.Join(' ', args));
        }
        var plan = HubClientService.Plan(5000);
        var other = HubClientService.Plan(5001);
        check(plan.Name == "Dorbit.Hub.Client-5000" && plan.Name != other.Name && plan.Arguments[^1] != other.Arguments[^1], "Hub startup service and saved configuration are independent per port");
        check(plan.ImagePath.Contains("--service-config") && !plan.ImagePath.Contains("--pass") && !plan.ImagePath.Contains("--user"), "Windows service image path contains no account password or username");
        check(WindowsServices.QuoteArgument("C:\\Program Files\\Dorbit\\") == "\"C:\\Program Files\\Dorbit\\\\\""
            && WindowsServices.QuoteArgument("a\"b") == "\"a\\\"b\"", "Windows image-path quoting handles spaces, quotes and trailing backslashes");

        if (!OperatingSystem.IsWindows())
            return;
        var directory = Path.Combine(Path.GetTempPath(), "Hub-startup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        await using var hub = HubServer.Create(new("http://127.0.0.1:0", Path.Combine(directory, "hub")));
        await hub.StartAsync(ct);
        hub.Services.GetRequiredService<UserStore>().Upsert("boot-user", "Boot-password-123", 1, true);
        var encrypted = SecureConfiguration.Protect("Boot-password-123");
        try
        {
            if (encrypted is not null)
            {
                var clientFile = Path.Combine(directory, "client-service.json");
                var clientPort = FreePort();
                SecureConfiguration.Write(clientFile, new HubClientSettings(hub.Urls.Single(), "boot-user", clientPort, encrypted));
                using var clientStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var clientHost = HubClientService.RunAsync(clientFile, clientStop.Token);
                var tunnelId = Dorbit.Hub.Transport.Wire.TunnelId("127.0.0.1", clientPort, "boot-user");
                try
                {
                    await Wait(() => Task.FromResult(hub.Services.GetRequiredService<TunnelRegistry>().Tunnels.ContainsKey(tunnelId)), ct);
                    check(true, "Hub service host loads saved encrypted credentials and starts forwarding without CLI prompts");
                }
                finally { await clientStop.CancelAsync(); await clientHost; }
            }

        }
        finally { await hub.StopAsync(ct); Directory.Delete(directory, true); }
    }
    private static int FreePort()
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
    private static async Task Wait(Func<Task<bool>> condition, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        while (!await condition())
            await Task.Delay(50, timeout.Token);
    }
}
