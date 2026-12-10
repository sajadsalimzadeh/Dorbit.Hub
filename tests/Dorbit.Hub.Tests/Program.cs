using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dorbit.Hub;
using Dorbit.Hub.Transport;

using Microsoft.Extensions.DependencyInjection;

var checks = 0;
Environment.SetEnvironmentVariable("Logging__LogLevel__Default", "Warning");
Environment.SetEnvironmentVariable("Logging__EventLog__LogLevel__Default", "None");
void Check(bool condition, string name) { if (!condition) throw new Exception("FAIL: " + name); Console.WriteLine("PASS: " + name); checks++; }
using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));
var ct = deadline.Token;
var data = Path.Combine(Path.GetTempPath(), "Dorbit-tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(data);
try
{
    await SecurityFeatureChecks.RunAsync(data, Check, ct);
    if (args.Contains("--security-only"))
    {
        Console.WriteLine($"ALL {checks} SECURITY FEATURE CHECKS PASSED");
        return;
    }
    await AdminUserChecks.RunAsync(data, Check);
    await SecurityUsageChecks.RunAsync(data, Check, ct);
    if (args.Contains("--admin-only"))
    {
        Console.WriteLine($"ALL {checks} ADMIN CHECKS PASSED");
        return;
    }
    Check(Wire.TunnelId("1.2.3.4", 3240, "Alice") == Wire.TunnelId("1.2.3.4", 3240, "alice"), "Deterministic tunnel identity");
    Check(Wire.TunnelId("1.2.3.4", 3240, "alice") != Wire.TunnelId("1.2.3.5", 3240, "alice"), "Public IP changes tunnel identity");
    await ServerOptionsChecks.RunAsync(data, Check, ct);
    var options = new HubServerOptions("http://127.0.0.1:0", data);
    await using var app = HubServer.Create(options);
    await app.StartAsync(ct);
    var server = new Uri(app.Urls.Single());
    using var http = new HttpClient(new HttpClientHandler { CookieContainer = new CookieContainer() }) { BaseAddress = server };
    using (var page = await http.GetAsync("/", ct))
        Check(page.IsSuccessStatusCode && (await page.Content.ReadAsStringAsync(ct)).Contains("Dorbit Hub"), "Administration page served from wwwroot");
    using (var script = await http.GetAsync("/admin.js", ct))
    using (var style = await http.GetAsync("/style.css", ct))
        Check(script.Content.Headers.ContentType?.MediaType == "text/javascript" && (await script.Content.ReadAsStringAsync(ct)).Contains("/api/")
            && style.Content.Headers.ContentType?.MediaType == "text/css" && (await style.Content.ReadAsStringAsync(ct)).Contains(":root"), "Static admin JavaScript and stylesheet have correct content types and contents");
    async Task<JsonElement> Session()
    {
        using var response = await http.GetAsync("/api/session", ct);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>(ct));
    }
    async Task<HttpResponseMessage> Post(string path, object body, string? csrf = null, string method = "POST")
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), path) { Content = JsonContent.Create(body) };
        if (csrf is not null)
            request.Headers.Add("X-CSRF", csrf);
        return await http.SendAsync(request, ct);
    }
    using (var login = await Post("/api/login", new
    {
        user = "admin",
        password = "admin"
    }))
        Check(login.IsSuccessStatusCode, "Bootstrap admin login");
    var session = await Session();
    var csrf = session.GetProperty("csrf").GetString()!;
    Check(session.GetProperty("mustChangePassword").GetBoolean(), "Mandatory first password change");
    using (var blocked = await http.GetAsync("/api/users", ct))
        Check(blocked.StatusCode == HttpStatusCode.Forbidden, "Admin APIs blocked before password change");
    using (var changed = await Post("/api/password", new
    {
        currentPassword = "admin",
        newPassword = "New-Admin-Password-123"
    }, csrf))
        Check(changed.IsSuccessStatusCode, "Administrator password change");
    using (var stale = await http.GetAsync("/api/session", ct))
        Check(stale.StatusCode == HttpStatusCode.Unauthorized, "Password rotation revokes session");
    using (var login = await Post("/api/login", new
    {
        user = "admin",
        password = "New-Admin-Password-123"
    }))
        login.EnsureSuccessStatusCode();
    session = await Session();
    csrf = session.GetProperty("csrf").GetString()!;
    using (var noCsrf = await Post("/api/users", new
    {
        name = "alice",
        maxTunnels = 1
    }))
        Check(noCsrf.StatusCode == HttpStatusCode.Forbidden, "CSRF protection");
    using (var create = await Post("/api/users", new
    {
        name = "alice",
        maxTunnels = 1
    }, csrf))
        Check(create.IsSuccessStatusCode, "Create user with tunnel quota");
    var users = app.Services.GetRequiredService<UserStore>();
    users.RecoverPassword("alice", "Alice-password-123");
    using (var editAdmin = await Post("/api/users/admin", new
    {
        maxTunnels = 2,
        enabled = true
    }, csrf, "PUT"))
        Check(editAdmin.IsSuccessStatusCode && users.Find("admin") is { Admin: true, MaxTunnels: 2 }, "Administrator tunnel quota can be edited without losing admin role");
    using (var stillLoggedIn = await http.GetAsync("/api/session", ct))
        Check(stillLoggedIn.IsSuccessStatusCode, "Administrator quota update preserves its login session");
    using (var disableAdmin = await Post("/api/users/admin", new
    {
        maxTunnels = 2,
        enabled = false
    }, csrf, "PUT"))
        Check(disableAdmin.StatusCode == HttpStatusCode.BadRequest && users.Find("admin")!.Enabled, "Administrator cannot be disabled through quota editing");
    using (var changeAdmin = await Post("/api/users/admin", new
    {
        password = "Do-not-change-123",
        maxTunnels = 2,
        enabled = true
    }, csrf, "PUT"))
        Check(changeAdmin.StatusCode == HttpStatusCode.BadRequest && users.Authenticate("admin", "New-Admin-Password-123") is not null, "Quota editing cannot replace administrator credentials");
    Check(new UserStore(Path.Combine(data, "users.json")).Authenticate("alice", "Alice-password-123") is not null, "Hashed user store persists");
    Check(!File.ReadAllText(Path.Combine(data, "users.json")).Contains("Alice-password-123"), "No plaintext Hub passwords on disk");
    users.Upsert("zero-quota", "Zero-quota-password-123", 0, true);
    using (var quotaStop = CancellationTokenSource.CreateLinkedTokenSource(ct))
    {
        var diagnosis = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var agent = new ProviderAgent(server, "zero-quota", "Zero-quota-password-123", 5000)
        {
            StatusChanged = text => { if (text.Contains("Published tunnel limit reached")) diagnosis.TrySetResult(text); }
        };
        var task = agent.RunAsync(quotaStop.Token);
        try
        {
            await diagnosis.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Check(true, "CLI explains quota 409 instead of an opaque upgrade error");
        }
        finally { await quotaStop.CancelAsync(); try { await task; } catch (OperationCanceledException) { } }
    }
    using (var wrong = new ClientWebSocket())
    {
        wrong.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:wrong")));
        try
        {
            await wrong.ConnectAsync(Wire.WebSocketUri(server, "/provider/3240"), ct);
            throw new Exception("Bad credentials accepted");
        }
        catch (WebSocketException) { Check(true, "Hub rejects invalid credentials before upgrade"); }
    }
    var backend = new TcpListener(IPAddress.Loopback, 0);
    backend.Start();
    var backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
    using var echoStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
    var echoTask = Task.Run(async () =>
    {
        var clients = new List<Task>();
        try
        {
            while (true)
            {
                var tcp = await backend.AcceptTcpClientAsync(echoStop.Token);
                clients.Add(Task.Run(async () =>
                {
                    using (tcp)
                    {
                        try
                        {
                            var stream = tcp.GetStream();
                            await stream.WriteAsync(Encoding.UTF8.GetBytes("server-first"), echoStop.Token);
                            var buffer = new byte[65536];
                            int n;
                            while ((n = await stream.ReadAsync(buffer, echoStop.Token)) != 0)
                                await stream.WriteAsync(buffer.AsMemory(0, n), echoStop.Token);
                        }
                        catch (Exception e) when (e is IOException or OperationCanceledException) { }
                    }
                }, CancellationToken.None));
            }
        }
        catch (OperationCanceledException) { }
        finally { await Task.WhenAll(clients); }
    }, CancellationToken.None);
    using var providerStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
    var published = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
    var provider = new ProviderAgent(server, "alice", "Alice-password-123", backendPort)
    {
        Authorize = h => new Admission(h.TryGetValue("Authorization", out var value) && value == "Basic fixture" ? 200 : 401),
        StatusChanged = text => { if (text.StartsWith("ws")) published.TrySetResult(new Uri(text)); }
    };
    var providerTask = provider.RunAsync(providerStop.Token);
    var tunnel = await published.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
    Check(tunnel.AbsolutePath == "/tunnels/" + Wire.TunnelId("127.0.0.1", backendPort, "alice"), "Published URL uses IP, forwarded port and username");
    using (var denied = new ClientWebSocket())
    {
        denied.Options.SetRequestHeader("X-Dorbit-Transport", "tcp-v1");
        try
        {
            await denied.ConnectAsync(tunnel, ct);
            throw new Exception("Device auth bypass");
        }
        catch (WebSocketException) { Check(true, "Provider rejects device credentials before consumer upgrade"); }
    }
    using (var quota = new ClientWebSocket())
    {
        quota.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:Alice-password-123")));
        try
        {
            await quota.ConnectAsync(Wire.WebSocketUri(server, $"/provider/{(backendPort == 65535 ? 65534 : backendPort + 1)}"), ct);
            throw new Exception("Quota bypass");
        }
        catch (WebSocketException) { Check(true, "Published tunnel limit enforced"); }
    }
    async Task RoundTrip()
    {
        using var socket = new ClientWebSocket();
        socket.Options.SetRequestHeader("X-Dorbit-Transport", "tcp-v1");
        socket.Options.SetRequestHeader("Authorization", "Basic fixture");
        await socket.ConnectAsync(tunnel, ct);
        var greeting = new byte[12];
        var offset = 0;
        while (offset < greeting.Length)
            offset += (await socket.ReceiveAsync(greeting.AsMemory(offset), ct)).Count;
        if (Encoding.UTF8.GetString(greeting) != "server-first")
            throw new Exception("Server-first direction corrupted");
        var payload = RandomNumberGenerator.GetBytes(256 * 1024 + 17);
        var receiving = Task.Run(async () =>
        {
            var actual = new byte[payload.Length];
            var received = 0;
            while (received < actual.Length)
                received += (await socket.ReceiveAsync(actual.AsMemory(received), ct)).Count;
            if (!actual.SequenceEqual(payload))
                throw new Exception("Binary payload corrupted");
        }, ct);
        for (var sent = 0; sent < payload.Length;)
        {
            var n = Math.Min(7001, payload.Length - sent);
            sent += n;
            await socket.SendAsync(payload.AsMemory(sent - n, n), WebSocketMessageType.Binary, sent == payload.Length, ct);
        }
        await receiving;
        socket.Abort();
    }
    await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => RoundTrip()));
    Check(true, "Concurrent full-duplex streams, server-first traffic and fragmented binary integrity");
    using (var consumerStop = CancellationTokenSource.CreateLinkedTokenSource(ct))
    {
        var consumer = new ConsumerListener(tunnel, 0, new Dictionary<string, string> { ["Authorization"] = "Basic fixture" });
        var consumerTask = consumer.RunAsync(consumerStop.Token);
        await consumer.Started.Task;
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync("127.0.0.1", consumer.BoundPort, ct);
            var stream = tcp.GetStream();
            var bytes = new byte[12];
            await stream.ReadExactlyAsync(bytes, ct);
            await stream.WriteAsync(new byte[] { 0, 255, 12 }, ct);
            bytes = new byte[3];
            await stream.ReadExactlyAsync(bytes, ct);
            Check(bytes.SequenceEqual(new byte[] { 0, 255, 12 }), "Standalone consumer CLI bridge to loopback TCP");
        }
        await consumerStop.CancelAsync();
        await consumerTask;
    }
    var registry = app.Services.GetRequiredService<TunnelRegistry>();
    registry.Tunnels.Values.Single().Control.Abort();
    await WaitUntil(() => registry.Tunnels.IsEmpty, ct);
    await WaitUntil(() => registry.Tunnels.ContainsKey(tunnel.Segments.Last()), ct);
    await RoundTrip();
    Check(true, "Provider reconnects with identical URL after socket failure");
    await HubStartupChecks.RunAsync(Check, ct);
    await HalfCloseTest(server, users, ct);
    await HttpProxyChecks.RunAsync(server, users, Check, ct);
    var usage = app.Services.GetRequiredService<UsageStore>();
    var traffic = usage.Snapshot("alice").Single(r => r.Day is null);
    Check(traffic.UploadBytes > 3 * 256 * 1024 && traffic.DownloadBytes > 3 * 256 * 1024 && traffic.Connections >= 4
        && traffic.PublicIp == "127.0.0.1" && traffic.Port == backendPort, "Real TCP forwarding records both directions, publisher IP, port and connections");
    Check(usage.Snapshot().Any(r => r.Day is null && r.User != "alice" && r.UploadBytes > 0 && r.DownloadBytes > 0), "HTTP and WebSocket forwarding also accumulate usage");



    await WaitUntil(() => registry.Pending.IsEmpty, ct);
    Check(true, "Completed HTTP and WebSocket requests release all relay reservations");
    registry.Revoke("alice");
    users.Upsert("alice", null, 1, false);
    await WaitUntil(() => registry.Tunnels.IsEmpty, ct);
    Check(users.Authenticate("alice", "Alice-password-123") is null, "Disabled user revoked");
    await providerStop.CancelAsync();
    try
    {
        await providerTask;
    }
    catch (OperationCanceledException) { }
    await echoStop.CancelAsync();
    backend.Stop();
    await echoTask;

    await app.StopAsync(ct);
    Console.WriteLine($"ALL {checks} CHECKS PASSED");
}
finally { Directory.Delete(data, true); }

static async Task WaitUntil(Func<bool> condition, CancellationToken ct)
{
    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
    timeout.CancelAfter(TimeSpan.FromSeconds(15));
    while (!condition())
        await Task.Delay(50, timeout.Token);
}

async Task HalfCloseTest(Uri server, UserStore users, CancellationToken ct)
{
    users.Upsert("halfclose", "Halfclose-password-123", 1, true);
    using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
    var backend = new TcpListener(IPAddress.Loopback, 0);
    backend.Start();
    var backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
    var serverTask = Task.Run(async () =>
    {
        using var socket = await backend.AcceptTcpClientAsync(stop.Token);
        var stream = socket.GetStream();
        using var request = new MemoryStream();
        await stream.CopyToAsync(request, stop.Token);
        await stream.WriteAsync(SHA256.HashData(request.ToArray()), stop.Token);
        socket.Client.Shutdown(SocketShutdown.Send);
    }, stop.Token);
    var registered = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
    var provider = new ProviderAgent(server, "halfclose", "Halfclose-password-123", backendPort)
    {
        StatusChanged = text => { if (text.StartsWith("ws")) registered.TrySetResult(new Uri(text)); }
    };
    var providerTask = provider.RunAsync(stop.Token);
    Task? consumerTask = null;
    try
    {
        var uri = await registered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        var consumer = new ConsumerListener(uri, 0);
        consumerTask = consumer.RunAsync(stop.Token);
        await consumer.Started.Task;
        using var socket = new TcpClient();
        await socket.ConnectAsync("127.0.0.1", consumer.BoundPort, ct);
        var stream = socket.GetStream();
        var data = RandomNumberGenerator.GetBytes(90001);
        await stream.WriteAsync(data, ct);
        socket.Client.Shutdown(SocketShutdown.Send);
        var response = new byte[32];
        await stream.ReadExactlyAsync(response, ct);
        Check(response.SequenceEqual(SHA256.HashData(data)), "TCP half-close preserves reply after request EOF");
        var eof = await stream.ReadAsync(new byte[1], ct);
        Check(eof == 0, "TCP half-close propagates response EOF");
        await serverTask;
    }
    finally
    {
        await stop.CancelAsync();
        backend.Stop();
        try
        {
            await providerTask;
        }
        catch (OperationCanceledException) { }
        if (consumerTask is not null)
            await consumerTask;
    }
}

