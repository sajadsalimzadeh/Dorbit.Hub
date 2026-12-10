using System.IdentityModel.Tokens.Jwt;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dorbit.Hub;
using Dorbit.Hub.Transport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

internal static class SecurityUsageChecks
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    public static async Task RunAsync(string directory, Action<bool, string> check, CancellationToken ct)
    {
        var clock = new Clock();
        var guard = new LoginGuard(clock);
        AuthenticationResult Fail() => new(null, null, null);
        AuthenticationResult Good() => new(new HubUser("alice", "", 1), null, null);
        for (var i = 0; i < 9; i++)
            check(guard.Attempt(i % 2 == 0 ? "Alice" : "ALICE", "ip1", Fail).RetryAfter == 0, "Pair failure before threshold " + i);
        check(guard.Attempt("alice", "ip1", Fail).RetryAfter == 1800, "Ten case-insensitive username + IP failures lock for thirty minutes");
        check(guard.Attempt("alice", "ip1", Good).User is null && guard.Attempt("alice", "ip2", Good).User is not null,
            "Username lock blocks correct credentials only on the offending IP");
        clock.Now += TimeSpan.FromMinutes(30);
        check(guard.Attempt("alice", "ip1", Good).User is not null, "Username lock expires without manual intervention");
        for (var i = 0; i < 9; i++)
            check(guard.Attempt("user" + i, "ip3", Fail).RetryAfter == 0, "IP rolling failure count " + (i + 1));
        check(guard.Attempt("another", "ip3", Fail).RetryAfter == 1800 && guard.Attempt("alice", "ip3", Good).User is null,
            "Ten failures across usernames block the IP for thirty minutes");
        clock.Now += TimeSpan.FromMinutes(30);
        check(guard.Attempt("alice", "ip3", Good).User is not null, "IP lock expires after thirty minutes");
        guard.Attempt("alice", "ip4", Fail);
        guard.Attempt("alice", "ip4", Fail);
        guard.Attempt("alice", "ip4", Good);
        check(guard.Attempt("alice", "ip4", Fail).RetryAfter == 0, "Successful login resets only its username + IP counter");

        var data = Path.Combine(directory, "security");
        await using var app = HubServer.Create(new("http://127.0.0.1:0", data, TrustedProxy: "127.0.0.1"));
        var users = app.Services.GetRequiredService<UserStore>();
        var roles = app.Services.GetRequiredService<RoleStore>();
        var auth = app.Services.GetRequiredService<AuthenticationService>();
        users.ChangePassword("admin", "admin", "Security-admin-password-123");
        users.Upsert("alice", "Alice-password-123", 2, true);
        users.Upsert("bob", "Bob-password-123", 2, true);
        var alice = auth.Issue(users.Find("alice")!, "198.51.100.1", "Alice CLI");
        var bob = auth.Issue(users.Find("bob")!, "198.51.100.2", "Bob CLI");
        var admin = auth.Issue(users.Find("admin")!, "127.0.0.1");
        check(new JwtSecurityTokenHandler().ReadJwtToken(alice.Token).Header.Alg == "HS256" && auth.Validate(alice.Token)?.User == "alice", "Issued access token is a signed valid JWT");
        check(auth.Login("bob", alice.Token, "198.51.100.40").User is null, "JWT cannot authenticate as a different username");
        var parts = alice.Token.Split('.');
        parts[1] = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"sub\":\"admin\"}")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        check(auth.Validate(string.Join('.', parts)) is null, "Tampered JWT payload is rejected");
        var forged = new JwtSecurityToken("Dorbit.Hub", "Dorbit.Hub", [], DateTime.UtcNow.AddMinutes(-2), DateTime.UtcNow.AddMinutes(2),
            new SigningCredentials(new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(64)), SecurityAlgorithms.HmacSha256));
        check(auth.Validate(new JwtSecurityTokenHandler().WriteToken(forged)) is null, "JWT signed with a different key is rejected");
        var persisted = new AuthenticationService(data, users, new LoginGuard(TimeProvider.System), TimeProvider.System);
        check(persisted.Validate(alice.Token) is not null && !File.ReadAllText(Path.Combine(data, "tokens.json")).Contains(alice.Token), "JWT key and token metadata survive restart without storing token plaintext");
        var futureClock = new Clock { Now = DateTimeOffset.UtcNow.AddHours(25) };
        check(new AuthenticationService(data, users, new LoginGuard(futureClock), futureClock).Validate(alice.Token) is null, "Expired JWT is rejected");

        await app.StartAsync(ct);
        var server = new Uri(app.Urls.Single());
        using var http = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = server };
        async Task<HttpResponseMessage> Request(string method, string path, string token, object? body = null, string? ip = null)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), path);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (ip is not null)
                request.Headers.Add("X-Forwarded-For", ip);
            if (body is not null)
                request.Content = JsonContent.Create(body);
            return await http.SendAsync(request, ct);
        }
        using (var personal = await Request("GET", "/api/usage", alice.Token))
        using (var forbidden = await Request("GET", "/api/users", alice.Token))
            check(personal.IsSuccessStatusCode && forbidden.StatusCode == HttpStatusCode.Forbidden, "Regular users access their dashboard but cannot manage users");
        using (var create = await Request("POST", "/api/roles", admin.Token, new
        {
            name = "support",
            permissions = new[] { "users.manage", "statistics.view" }
        }))
            create.EnsureSuccessStatusCode();
        using (var assign = await Request("POST", "/api/users/alice/roles", admin.Token, new
        {
            roles = new[] { "support", "user" }
        }))
            assign.EnsureSuccessStatusCode();
        using (var allowed = await Request("GET", "/api/users", alice.Token))
            check(allowed.IsSuccessStatusCode && new UserStore(Path.Combine(data, "users.json")).Find("alice")!.Roles!.Contains("support"), "Assigned custom role grants permissions immediately and persists");
        using (var edit = await Request("POST", "/api/roles", admin.Token, new
        {
            name = "support",
            permissions = Array.Empty<string>()
        }))
            edit.EnsureSuccessStatusCode();
        using (var denied = await Request("GET", "/api/users", alice.Token))
            check(denied.StatusCode == HttpStatusCode.Forbidden, "Role permission removal applies immediately to existing JWTs");
        using (var escalation = await Request("POST", "/api/users/alice/roles", alice.Token, new
        {
            roles = new[] { "admin" }
        }))
            check(escalation.StatusCode == HttpStatusCode.Forbidden, "User cannot self-assign administrator privileges");
        using (var revokeOther = await Request("DELETE", $"/api/tokens/{bob.Session.Id}", alice.Token))
            check(revokeOther.StatusCode == HttpStatusCode.NotFound && auth.Validate(bob.Token) is not null, "User cannot revoke another user's token");
        using (var list = await Request("GET", "/api/tokens", alice.Token))
        {
            var json = await list.Content.ReadAsStringAsync(ct);
            check(json.Contains("Alice CLI") && !json.Contains("Bob CLI") && !json.Contains(alice.Token), "Token listing is owner-scoped and does not reveal JWTs");
        }
        using (var tokenLogin = await Request("POST", "/api/login", "", new
        {
            user = "alice",
            password = alice.Token
        }))
        {
            tokenLogin.EnsureSuccessStatusCode();
            var body = await tokenLogin.Content.ReadFromJsonAsync<JsonElement>(ct);
            check(body.GetProperty("token").GetString() == alice.Token, "Dashboard JWT login reuses the existing token without extending its expiry");
        }
        using var control = new ClientWebSocket();
        control.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:" + alice.Token)));
        await control.ConnectAsync(Wire.WebSocketUri(server, "/provider/4567"), ct);
        var registered = await Wire.ReceiveAsync(control, ct);
        var registry = app.Services.GetRequiredService<TunnelRegistry>();
        check(registered?.Type == "registered" && registry.Tunnels.Values.Single().TokenId == alice.Session.Id, "CLI accepts a valid JWT in the password field and links the tunnel to its token");
        using (var revoked = await Request("DELETE", $"/api/tokens/{alice.Session.Id}", alice.Token))
            revoked.EnsureSuccessStatusCode();
        check(registry.Tunnels.IsEmpty && auth.Validate(alice.Token) is null
            && new AuthenticationService(data, users, new LoginGuard(TimeProvider.System), TimeProvider.System).Validate(alice.Token) is null,
            "Revocation disconnects dependent tunnels immediately and remains effective after restart");
        using (var revokedLogin = await Request("POST", "/api/login", "", new
        {
            user = "alice",
            password = alice.Token
        }))
            check(revokedLogin.StatusCode == HttpStatusCode.Unauthorized, "Revoked JWT cannot be exchanged for a new dashboard session");

        for (var i = 0; i < 10; i++)
        {
            using var failure = await Request("POST", "/api/login", "", new
            {
                user = "bob",
                password = "wrong"
            }, "198.51.100.10");
            check(failure.StatusCode == (i == 9 ? HttpStatusCode.TooManyRequests : HttpStatusCode.Unauthorized), "Real login failure / lock response " + (i + 1));
        }
        using (var blocked = await Request("POST", "/api/login", "", new
        {
            user = "bob",
            password = "Bob-password-123"
        }, "198.51.100.10"))
        using (var otherIp = await Request("POST", "/api/login", "", new
        {
            user = "bob",
            password = "Bob-password-123"
        }, "198.51.100.11"))
            check(blocked.StatusCode == HttpStatusCode.TooManyRequests && blocked.Headers.RetryAfter is not null && otherIp.IsSuccessStatusCode,
                "Forwarded trusted source IP enforces local lock without blocking login from a different IP");
        using (var blockedProvider = new ClientWebSocket())
        {
            blockedProvider.Options.CollectHttpResponseDetails = true;
            blockedProvider.Options.SetRequestHeader("X-Forwarded-For", "198.51.100.10");
            blockedProvider.Options.SetRequestHeader("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("bob:Bob-password-123")));
            try
            {
                await blockedProvider.ConnectAsync(Wire.WebSocketUri(server, "/provider/4568"), ct);
                throw new Exception("Provider bypassed login guard");
            }
            catch (WebSocketException) { check(blockedProvider.HttpStatusCode == HttpStatusCode.TooManyRequests, "Dashboard username + IP lock is also enforced on provider authentication"); }
        }
        using (var bearerProvider = new ClientWebSocket())
        {
            bearerProvider.Options.SetRequestHeader("Authorization", "Bearer " + bob.Token);
            await bearerProvider.ConnectAsync(Wire.WebSocketUri(server, "/provider/4569"), ct);
            check((await Wire.ReceiveAsync(bearerProvider, ct))?.Type == "registered", "Provider endpoint also accepts JWT Bearer authentication");
            bearerProvider.Abort();
        }

        var usage = app.Services.GetRequiredService<UsageStore>();
        using var socket = new ClientWebSocket();
        var sample = new TunnelSession("usage-fixture", users.Find("bob")!, socket, "203.0.113.1", 3240);
        await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(() => { for (var i = 0; i < 1000; i++) usage.Record(sample, 17, 29, 1); }, ct)));
        var total = usage.Snapshot("bob").Single(r => r.Day is null && r.TunnelId == sample.Id);
        check(total is { UploadBytes: 170000, DownloadBytes: 290000, Connections: 10000, PublicIp: "203.0.113.1", Port: 3240 }, "Concurrent usage counters preserve bytes, connections, publisher IP and destination port");
        await usage.PersistAsync(ct);
        var recovered = new UsageStore(data, TimeProvider.System).Snapshot("bob");
        check(recovered.Single(r => r.Day is null && r.TunnelId == sample.Id) == total && recovered.Single(r => r.Day is not null && r.TunnelId == sample.Id).UploadBytes == total.UploadBytes,
            "Usage persists and recovers both lifetime totals and daily statistics");
        using (var mine = await Request("GET", "/api/usage", bob.Token))
        using (var globalDenied = await Request("GET", "/api/statistics", bob.Token))
        using (var global = await Request("GET", "/api/statistics", admin.Token))
            check((await mine.Content.ReadAsStringAsync(ct)).Contains("203.0.113.1") && globalDenied.StatusCode == HttpStatusCode.Forbidden && global.IsSuccessStatusCode,
                "Usage dashboard is owner-scoped and global statistics require explicit permission");
        users.ChangePassword("bob", "Bob-password-123", "New-Bob-password-123");
        check(auth.Validate(bob.Token) is null, "Password rotation invalidates all existing user JWTs");
        // Old stamp-invalid tokens must not exhaust the active-token cap after password rotation.
        var oldBob = users.Find("bob")!;
        for (var i = 0; i < 5; i++)
            auth.Issue(oldBob, "127.0.0.1", "quota regression");
        users.ChangePassword("bob", "New-Bob-password-123", "Rotated-Bob-password-123");
        check(auth.Validate(auth.Issue(users.Find("bob")!, "127.0.0.1").Token) is not null,
            "Invalidated tokens do not prevent login or issuing new tokens after password rotation");
        usage.Record(sample, upload: 3);
        using (var flushDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            flushDeadline.CancelAfter(TimeSpan.FromSeconds(65));
            while (new UsageStore(data, TimeProvider.System).Snapshot("bob").Single(r => r.Day is null && r.TunnelId == sample.Id).UploadBytes != 170003)
                await Task.Delay(250, flushDeadline.Token);
        }
        check(true, "Hosted service persists in-memory traffic automatically within one minute");
        usage.Record(sample, upload: 7);
        await app.StopAsync(ct);
        check(new UsageStore(data, TimeProvider.System).Snapshot("bob").Single(r => r.Day is null && r.TunnelId == sample.Id).UploadBytes == 170010,
            "Graceful shutdown flushes usage collected since the previous minute");
        var historyPath = Path.Combine(directory, "usage-history");
        Directory.CreateDirectory(historyPath);
        var historyClock = new Clock { Now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero) };
        var history = new UsageStore(historyPath, historyClock);
        var historySession = new TunnelSession("history", users.Find("bob")!, socket, "203.0.113.1", 3240);
        history.Record(historySession, 100, 200);
        historyClock.Now += TimeSpan.FromDays(90);
        var oldCulture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fa-IR");
            history.Record(historySession, 300, 400);
            await history.PersistAsync(ct);
        }
        finally { CultureInfo.CurrentCulture = oldCulture; }
        var retained = history.Snapshot();
        check(retained.Single(r => r.Day is not null).Day == "2026-04-01", "UTC usage dates remain Gregorian under Persian server culture");
        check(retained.Count(r => r.Day is not null) == 1 && retained.Single(r => r.Day is null).UploadBytes == 400,
            "Daily counters roll over and expire after ninety days while lifetime totals remain");
    }
}
