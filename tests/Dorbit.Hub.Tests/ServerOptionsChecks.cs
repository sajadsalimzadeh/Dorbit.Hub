using System.Net;
using System.Net.WebSockets;
using System.Text;
using Dorbit.Hub;
using Dorbit.Hub.Transport;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

internal static class ServerOptionsChecks
{
    public static async Task RunAsync(string data, Action<bool, string> check, CancellationToken ct)
    {
        var parsed = HubArguments.Parse(["server", "start", "--public-url", "https://first.example.com",
            "--public-url", "https://second.example.com;https://third.example.com:8443",
            "--trusted-proxy", "192.0.2.1", "--trusted-proxy", "127.0.0.1;::1"]);
        check(parsed.Options["public-url"] == "https://first.example.com;https://second.example.com;https://third.example.com:8443"
            && parsed.Options["trusted-proxy"] == "192.0.2.1;127.0.0.1;::1", "Server CLI accepts repeated options and semicolon lists together");
        foreach (var args in new[]
        {
            new[] { "server", "start", "--data", "a", "--data", "b" },
            new[] { "client", "--server", "https://a.example.com", "--server", "https://b.example.com" }
        })
        {
            var rejected = false;
            try
            {
                HubArguments.Parse(args);
            }
            catch (ArgumentException) { rejected = true; }
            check(rejected, "Unrelated CLI options still reject duplicates");
        }
        foreach (var options in new[]
        {
            new HubServerOptions("http://127.0.0.1:0", data, "https://valid.example.com;ftp://invalid.example.com"),
            new HubServerOptions("http://127.0.0.1:0", data, TrustedProxy: "127.0.0.1;invalid"),
            new HubServerOptions("http://127.0.0.1:0", data, "https://valid.example.com;"),
            new HubServerOptions("http://127.0.0.1:0", data, TrustedProxy: "")
        })
        {
            var rejected = false;
            try
            {
                await using var invalid = HubServer.Create(options);
            }
            catch (Exception e) when (e is ArgumentException or FormatException) { rejected = true; }
            check(rejected, "Invalid entries in server option lists fail at startup");
        }
        await using var app = HubServer.Create(new("http://127.0.0.1:0", Path.Combine(data, "multi-options"),
            parsed.Options["public-url"], parsed.Options["trusted-proxy"]));
        var forwarded = app.Services.GetRequiredService<IOptions<ForwardedHeadersOptions>>().Value;
        check(new[] { "192.0.2.1", "127.0.0.1", "::1" }.All(ip => forwarded.KnownProxies.Contains(IPAddress.Parse(ip))),
            "All configured IPv4 and IPv6 proxies are trusted");
        await app.StartAsync(ct);
        app.Services.GetRequiredService<UserStore>().Upsert("multi", "Multi-password-123", 10, true);
        try
        {
            await Register("SECOND.example.com", "wss://second.example.com", 5000);
            await Register("third.example.com:8443", "wss://third.example.com:8443", 5001);
            await Register("unknown.example.com", "wss://first.example.com", 5002);
            await Register("third.example.com:9443", "wss://first.example.com", 5003);
        }
        finally { await app.StopAsync(ct); }

        async Task Register(string host, string expected, int port)
        {
            using var socket = new ClientWebSocket();
            socket.Options.SetRequestHeader("Host", host);
            socket.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("multi:Multi-password-123")));
            socket.Options.SetRequestHeader("X-Forwarded-For", "203.0.113.42");
            await socket.ConnectAsync(Wire.WebSocketUri(new Uri(app.Urls.Single()), $"/provider/{port}"), ct);
            var registered = await Wire.ReceiveAsync(socket, ct);
            var id = Wire.TunnelId("203.0.113.42", port, "multi");
            check(registered?.Address == expected + "/tunnels/" + id
                && registered.BaseAddress == expected.Replace("wss://", "https://") + "/tunnels/" + id + "/",
                $"Public URL selection for {host} and forwarded IP through the second trusted proxy");
            socket.Abort();
        }
    }
}
