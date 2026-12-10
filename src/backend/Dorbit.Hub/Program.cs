using Dorbit.Hub;
using Dorbit.Hub.Transport;
using Dorbit.Hub.Hosting;

return await HubCommand.RunAsync(args);

public static class HubCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || args.Contains("--help"))
        {
            Help();
            return 0;
        }
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        try
        {
            var parsed = HubArguments.Parse(args);
            var options = parsed.Options;
            string? Option(string name, string? fallback = null) => options.TryGetValue(name, out var value) ? value : fallback;
            string Required(string name) => Option(name) ?? throw new ArgumentException($"Missing --{name}");
            int Port(string name, int? fallback = null) => int.TryParse(Option(name), out var p) && p is > 0 and <= 65535 ? p
                : fallback ?? throw new ArgumentException($"--{name} must be 1–65535.");
            if (parsed.Mode == "server")
            {
                await using var app = HubServer.Create(new(Option("urls", "http://127.0.0.1:5080")!,
                    Path.GetFullPath(Option("data", "../data")!, AppContext.BaseDirectory), Option("public-url"), Option("trusted-proxy")));
                await app.RunAsync(stop.Token);
            }
            else if (parsed.Mode == "client")
            {
                if (Option("service-config") is { } config)
                    await HubClientService.RunAsync(config, stop.Token);
                else if (options.ContainsKey("remove-startup"))
                {
                    var name = WindowsServices.HubClientName(Port("port"));
                    await WindowsServices.RemoveAsync(name, stop.Token);
                    Console.WriteLine($"Removed startup service {name}. Saved configuration was preserved.");
                }
                else
                {
                    if (options.ContainsKey("startup"))
                        WindowsServices.RequireAdministrator();
                    var server = new Uri(Required("server"));
                    var user = Required("user");
                    var port = Port("port");
                    if (server.UserInfo.Length != 0)
                        throw new ArgumentException("Do not embed credentials in the server URI.");
                    _ = Wire.WebSocketUri(server, "/");
                    var password = Option("pass") ?? Environment.GetEnvironmentVariable("DORBIT_PASSWORD") ?? ReadPassword();
                    if (password.Length == 0)
                        throw new ArgumentException("Hub password or JWT is required.");
                    if (options.ContainsKey("startup"))
                    {
                        await HubClientService.InstallAsync(server.ToString(), user, password, port, stop.Token);
                        Console.WriteLine($"Installed and started {WindowsServices.HubClientName(port)} (Automatic / before sign-in).");
                        Console.WriteLine($"Status and BASE_URL: {Path.Combine(Path.GetDirectoryName(HubClientService.Plan(port).Arguments[^1])!, "status.json")}");
                    }
                    else
                    {
                        var agent = new ProviderAgent(server, user, password, port) { StatusChanged = Console.WriteLine };
                        await agent.RunAsync(stop.Token);
                    }
                }
            }
            else if (parsed.Mode == "connect")
            {
                var listener = new ConsumerListener(new Uri(Required("address")), Port("port")) { StatusChanged = Console.WriteLine };
                Console.WriteLine("Listening on loopback; Ctrl+C to stop.");
                await listener.RunAsync(stop.Token);
            }
            else
                throw new ArgumentException("Unknown command. Use --help.");
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }
    private static string ReadPassword()
    {
        if (Console.IsInputRedirected)
            throw new ArgumentException("Provide --pass or DORBIT_PASSWORD when stdin is redirected.");
        Console.Write("Password or JWT: ");
        var password = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Enter)
                break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                    password.Length--;
            }
            else if (!char.IsControl(key.KeyChar))
                password.Append(key.KeyChar);
        }
        Console.WriteLine();
        return password.ToString();
    }
    private static void Help() => Console.WriteLine("""
        Dorbit.Hub server start [--urls http://127.0.0.1:5080] [--data ../data]
            [--public-url https://hub.example.com] [--trusted-proxy 127.0.0.1]
        --public-url and --trusted-proxy can be repeated or contain a quoted semicolon-separated list.
        Public URLs match the request host and port; the first URL is the fallback.
        Dorbit.Hub client --server https://hub.example.com --user USER --port 3240 [--pass PASSWORD] [--startup]
        Dorbit.Hub client --remove-startup --port 3240
        Dorbit.Hub client connect --address wss://hub.example.com/tunnels/ID --port 5000
        --pass accepts either a password or a valid JWT belonging to --user.
        Credential fallback: DORBIT_PASSWORD, then hidden interactive prompt (password or JWT).
        --startup installs and starts Dorbit.Hub.Client-PORT as an automatic Windows service.
        Install/remove require Administrator and the compact single-file executable.
        Local targets/listeners always use 127.0.0.1. Use WSS outside a trusted local network.
        """);
}
