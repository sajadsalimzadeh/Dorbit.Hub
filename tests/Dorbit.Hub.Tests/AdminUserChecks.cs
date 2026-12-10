using System.Net.WebSockets;
using System.Text;
using Dorbit.Hub;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

internal static class AdminUserChecks
{
    private sealed class BodyDetection : IHttpRequestBodyDetectionFeature
    {
        public bool CanHaveBody => true;
    }
    public static async Task RunAsync(string directory, Action<bool, string> check)
    {
        var path = Path.Combine(directory, "deletion", "users.json");
        await using var app = HubServer.Create(new("http://127.0.0.1:0", Path.GetDirectoryName(path)!));
        var users = app.Services.GetRequiredService<UserStore>();
        var endpoints = ((IEndpointRouteBuilder)app).DataSources.SelectMany(source => source.Endpoints).OfType<RouteEndpoint>().ToArray();
        async Task<DefaultHttpContext> Request(string route, string method, string? body = null, string? cookie = null, string? csrf = null, string? name = null, string? origin = null)
        {
            using var scope = app.Services.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Method = method;
            context.Request.Scheme = "https";
            context.Request.Host = new HostString("hub.example.com");
            context.Response.Body = new MemoryStream();
            if (body is not null)
            {
                context.Features.Set<IHttpRequestBodyDetectionFeature>(new BodyDetection());
                var bytes = Encoding.UTF8.GetBytes(body);
                context.Request.Body = new MemoryStream(bytes);
                context.Request.ContentType = "application/json";
                context.Request.ContentLength = bytes.Length;
            }
            if (cookie is not null)
                context.Request.Headers.Cookie = cookie;
            if (csrf is not null)
                context.Request.Headers["X-CSRF"] = csrf;
            if (origin is not null)
                context.Request.Headers.Origin = origin;
            if (name is not null)
                context.Request.RouteValues["name"] = name;
            var endpoint = endpoints.Single(e => e.RoutePattern.RawText == route && e.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.Contains(method));
            context.SetEndpoint(endpoint);
            await endpoint.RequestDelegate!(context);
            return context;
        }
        check((await Request("/api/users/{name}", "DELETE", name: "admin")).Response.StatusCode == 403, "Anonymous user deletion is forbidden");
        check((await Request("/api/users/{name}/reset-password", "POST", name: "admin")).Response.StatusCode == 403, "Anonymous password reset is forbidden");
        var firstLogin = await Request("/api/login", "POST", """{"user":"admin","password":"admin"}""");
        var firstCookie = firstLogin.Response.Headers.SetCookie.ToString().Split(';')[0];
        check((await Request("/api/users/{name}", "DELETE", cookie: firstCookie, name: "admin")).Response.StatusCode == 403, "User deletion blocked until initial password change");
        users.ChangePassword("admin", "admin", "Delete-tests-password-123");
        var login = await Request("/api/login", "POST", """{"user":"admin","password":"Delete-tests-password-123"}""");
        check(login.Response.StatusCode == 200 && login.Response.Headers.SetCookie.Count > 0, "Deletion fixture administrator signs in");
        var cookie = login.Response.Headers.SetCookie.ToString().Split(';')[0];
        var session = await Request("/api/session", "GET", cookie: cookie);
        session.Response.Body.Position = 0;
        using var sessionJson = await System.Text.Json.JsonDocument.ParseAsync(session.Response.Body);
        var csrf = sessionJson.RootElement.GetProperty("csrf").GetString();
        const string createBody = """{"name":"generated-user","maxTunnels":3,"enabled":true}""";
        check((await Request("/api/users", "POST", createBody, cookie: cookie)).Response.StatusCode == 403, "Generated user creation requires CSRF token");
        var created = await Request("/api/users", "POST", createBody, cookie: cookie, csrf: csrf);
        async Task<string> Password(DefaultHttpContext response)
        {
            response.Response.Body.Position = 0;
            using var json = await System.Text.Json.JsonDocument.ParseAsync(response.Response.Body);
            return json.RootElement.GetProperty("password").GetString()!;
        }
        bool ValidGeneratedPassword(string password) => password.Length == 20 && password.All(char.IsAsciiLetterOrDigit)
            && password.Any(char.IsLower) && password.Any(char.IsUpper) && password.Any(char.IsDigit);
        var generatedPassword = await Password(created);
        check(created.Response.StatusCode == 200 && ValidGeneratedPassword(generatedPassword)
            && users.Authenticate("generated-user", generatedPassword) is { MaxTunnels: 3 }, "Creation generates an alphanumeric password containing lower-case, upper-case and digits");
        check(created.Response.Headers.CacheControl == "no-store" && !File.ReadAllText(path).Contains(generatedPassword), "Generated password response cannot be cached and plaintext is not persisted");
        check((await Request("/api/users", "POST", createBody, cookie: cookie, csrf: csrf)).Response.StatusCode == 409
            && users.Authenticate("generated-user", generatedPassword) is not null, "Duplicate creation cannot overwrite an existing account or password");
        var updated = await Request("/api/users/{name}", "PUT", """{"maxTunnels":4,"enabled":true}""", cookie: cookie, csrf: csrf, name: "generated-user");
        check(updated.Response.StatusCode == 200 && users.Authenticate("generated-user", generatedPassword) is { MaxTunnels: 4 }, "Editing user settings without a password preserves the generated credential");
        check((await Request("/api/users/{name}/reset-password", "POST", cookie: cookie, name: "generated-user")).Response.StatusCode == 403, "Password reset requires CSRF token");
        check((await Request("/api/users/{name}/reset-password", "POST", cookie: cookie, csrf: csrf, name: "generated-user", origin: "https://evil.example.com")).Response.StatusCode == 403
            && users.Authenticate("generated-user", generatedPassword) is not null, "Cross-origin reset is rejected without changing the password");
        check((await Request("/api/users/{name}/reset-password", "POST", cookie: cookie, csrf: csrf, name: "ADMIN")).Response.StatusCode == 400
            && users.Authenticate("admin", "Delete-tests-password-123") is not null, "Administrator credential cannot be reset through user operations");
        var passwordRegistry = app.Services.GetRequiredService<TunnelRegistry>();
        using var passwordSocket = new ClientWebSocket();
        var oldUser = users.Find("generated-user")!;
        var passwordTunnel = new TunnelSession("password-test", oldUser, passwordSocket);
        passwordRegistry.Tunnels.TryAdd(passwordTunnel.Id, passwordTunnel);
        var reset = await Request("/api/users/{name}/reset-password", "POST", cookie: cookie, csrf: csrf, name: "GENERATED-USER");
        var resetPassword = await Password(reset);
        check(reset.Response.StatusCode == 200 && ValidGeneratedPassword(resetPassword) && resetPassword != generatedPassword
            && users.Authenticate("generated-user", generatedPassword) is null && users.Authenticate("generated-user", resetPassword) is { MaxTunnels: 4 }
            && users.Find("generated-user")!.Stamp != oldUser.Stamp, "Reset replaces the password and authentication stamp while preserving settings");
        check(passwordRegistry.Tunnels.IsEmpty && passwordTunnel.Stop.IsCancellationRequested, "Password reset disconnects active user tunnels");
        check(reset.Response.Headers.CacheControl == "no-store" && !File.ReadAllText(path).Contains(resetPassword)
            && new UserStore(path).Authenticate("generated-user", resetPassword) is not null, "Reset persists only the password hash and prevents response caching");
        users.Upsert("generated-user", null, 4, false);
        var disabledReset = await Request("/api/users/{name}/reset-password", "POST", cookie: cookie, csrf: csrf, name: "generated-user");
        check(disabledReset.Response.StatusCode == 200 && users.Find("generated-user") is { Enabled: false, MaxTunnels: 4 }, "Reset does not enable a disabled user");
        check((await Request("/api/users/{name}/reset-password", "POST", cookie: cookie, csrf: csrf, name: "missing-user")).Response.StatusCode == 404, "Missing user password reset returns 404");
        var list = await Request("/api/users", "GET", cookie: cookie);
        list.Response.Body.Position = 0;
        using (var reader = new StreamReader(list.Response.Body))
        {
            var json = await reader.ReadToEndAsync();
            check(!json.Contains("password", StringComparison.OrdinalIgnoreCase) && !json.Contains("hash", StringComparison.OrdinalIgnoreCase), "User list does not expose passwords or hashes");
        }
        users.Upsert("remove-me", "User-password-123", 1, true);
        check((await Request("/api/users/{name}", "DELETE", cookie: cookie, name: "remove-me")).Response.StatusCode == 403 && users.Find("remove-me") is not null, "Deletion requires CSRF token");
        check((await Request("/api/users/{name}", "DELETE", cookie: cookie, csrf: csrf, name: "remove-me", origin: "https://evil.example.com")).Response.StatusCode == 403, "Cross-origin deletion is forbidden");
        check((await Request("/api/users/{name}", "DELETE", cookie: cookie, csrf: csrf, name: "ADMIN")).Response.StatusCode == 400 && users.Find("admin") is { Admin: true }, "Administrator deletion is rejected case-insensitively");
        var registry = app.Services.GetRequiredService<TunnelRegistry>();
        using var socket = new ClientWebSocket();
        var tunnel = new TunnelSession("delete-test", users.Find("remove-me")!, socket);
        registry.Tunnels.TryAdd(tunnel.Id, tunnel);
        var deleted = await Request("/api/users/{name}", "DELETE", cookie: cookie, csrf: csrf, name: "REMOVE-ME", origin: "https://hub.example.com");
        check(deleted.Response.StatusCode == 200 && users.Find("remove-me") is null && new UserStore(path).Find("remove-me") is null, "User deletion persists and matches username case-insensitively");
        check(registry.Tunnels.IsEmpty && tunnel.Stop.IsCancellationRequested && users.Authenticate("remove-me", "User-password-123") is null, "Deletion revokes active tunnels and prevents authentication");
        check((await Request("/api/users/{name}", "DELETE", cookie: cookie, csrf: csrf, name: "remove-me")).Response.StatusCode == 404, "Missing user deletion returns 404");
    }
}
