using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Dorbit.Hub;

public static class AdminApi
{
    private sealed record Session(string User, string Stamp, string Csrf, DateTimeOffset Expires);
    public sealed record Login(string User, string Password);
    public sealed record PasswordChange(string CurrentPassword, string NewPassword);
    public sealed record UserEdit(string Name, string? Password, int MaxTunnels, bool Enabled = true);
    public sealed record UserCreate(string Name, int MaxTunnels, bool Enabled = true);

    public static void Map(WebApplication app)
    {
        var sessions = new ConcurrentDictionary<string, Session>();
        app.MapPost("/api/login", (HttpContext ctx, Login input, UserStore users) =>
        {
            if (!SameOrigin(ctx)) return Results.StatusCode(403);
            foreach (var old in sessions.Where(s => s.Value.Expires < DateTimeOffset.UtcNow)) sessions.TryRemove(old.Key, out _);
            var user = users.Authenticate(input.User, input.Password);
            if (user is not { Admin: true }) return Results.Unauthorized();
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            sessions[token] = new(user.Name, user.Stamp, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), DateTimeOffset.UtcNow.AddHours(8));
            ctx.Response.Cookies.Append("dorbit-admin", token, new CookieOptions
            { HttpOnly = true, Secure = ctx.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/api", MaxAge = TimeSpan.FromHours(8) });
            return Results.Ok(new { user.Name, user.MustChangePassword });
        }).RequireRateLimiting("auth");

        app.MapGet("/api/session", (HttpContext ctx, UserStore users) =>
        {
            var s = GetSession(ctx, users);
            return s is null ? Results.Unauthorized() : Results.Ok(new { s.User, s.Csrf, users.Find(s.User)!.MustChangePassword });
        });
        app.MapPost("/api/logout", (HttpContext ctx, UserStore users) =>
        {
            if (!Authorized(ctx, users, allowPasswordChange: true)) return Results.StatusCode(403);
            sessions.TryRemove(ctx.Request.Cookies["dorbit-admin"]!, out _);
            ctx.Response.Cookies.Delete("dorbit-admin", new CookieOptions { Path = "/api" });
            return Results.Ok();
        });
        app.MapPost("/api/password", (HttpContext ctx, PasswordChange input, UserStore users, TunnelRegistry registry) =>
        {
            if (!Authorized(ctx, users, allowPasswordChange: true)) return Results.StatusCode(403);
            var session = GetSession(ctx, users)!;
            try { users.ChangePassword(session.User, input.CurrentPassword, input.NewPassword); registry.Revoke(session.User); }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            sessions.TryRemove(ctx.Request.Cookies["dorbit-admin"]!, out _);
            ctx.Response.Cookies.Delete("dorbit-admin", new CookieOptions { Path = "/api" });
            return Results.Ok();
        });
        app.MapGet("/api/users", (HttpContext ctx, UserStore users, TunnelRegistry registry) =>
        {
            if (!Authorized(ctx, users)) return Results.StatusCode(403);
            return Results.Ok(users.All().Select(u => new { u.Name, u.MaxTunnels, u.Enabled, u.Admin,
                ActiveTunnels = registry.Tunnels.Values.Count(t => t.User.Name == u.Name) }));
        });
        app.MapPost("/api/users", (HttpContext ctx, UserEdit input, UserStore users, TunnelRegistry registry) =>
        {
            if (!Authorized(ctx, users)) return Results.StatusCode(403);
            try { users.Upsert(input.Name, input.Password, input.MaxTunnels, input.Enabled); registry.Revoke(input.Name); }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            return Results.Ok();
        });
        app.MapPost("/api/users/create", (HttpContext ctx, UserCreate input, UserStore users) =>
        {
            if (!Authorized(ctx, users)) return Results.StatusCode(403);
            ctx.Response.Headers.CacheControl = "no-store";
            try
            {
                var password = users.CreateWithGeneratedPassword(input.Name, input.MaxTunnels, input.Enabled);
                return Results.Ok(new { input.Name, Password = password });
            }
            catch (InvalidOperationException e) { return Results.Conflict(new { error = e.Message }); }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        app.MapPost("/api/users/{name}/reset-password", (HttpContext ctx, string name, UserStore users, TunnelRegistry registry) =>
        {
            if (!Authorized(ctx, users)) return Results.StatusCode(403);
            ctx.Response.Headers.CacheControl = "no-store";
            try
            {
                var password = users.ResetPassword(name);
                if (password is null) return Results.NotFound(new { error = "User not found." });
                registry.Revoke(name);
                return Results.Ok(new { Name = name, Password = password });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        app.MapDelete("/api/users/{name}", (HttpContext ctx, string name, UserStore users, TunnelRegistry registry) =>
        {
            if (!Authorized(ctx, users)) return Results.StatusCode(403);
            try
            {
                if (!users.Delete(name)) return Results.NotFound(new { error = "User not found." });
                registry.Revoke(name);
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            return Results.Ok();
        });
        app.MapGet("/api/tunnels", (HttpContext ctx, UserStore users, TunnelRegistry registry) =>
            Authorized(ctx, users) ? Results.Ok(registry.Tunnels.Values.Select(s => new { s.Id, User = s.User.Name, Streams = s.Streams.Count })) : Results.StatusCode(403));

        Session? GetSession(HttpContext ctx, UserStore users)
        {
            return ctx.Request.Cookies.TryGetValue("dorbit-admin", out var token) && sessions.TryGetValue(token, out var s)
                && s.Expires > DateTimeOffset.UtcNow && users.Find(s.User) is { Admin: true, Enabled: true } user && user.Stamp == s.Stamp ? s : null;
        }
        bool Authorized(HttpContext ctx, UserStore users, bool allowPasswordChange = false)
        {
            var s = GetSession(ctx, users);
            if (s is null || (!allowPasswordChange && users.Find(s.User)!.MustChangePassword)) return false;
            return HttpMethods.IsGet(ctx.Request.Method) || (SameOrigin(ctx) && HubServer.FixedEquals(ctx.Request.Headers["X-CSRF"].ToString(), s.Csrf));
        }
    }
    private static bool SameOrigin(HttpContext ctx)
    {
        var origin = ctx.Request.Headers.Origin.ToString();
        return origin.Length == 0 || Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            && uri.Authority.Equals(ctx.Request.Host.Value, StringComparison.OrdinalIgnoreCase) && uri.Scheme == ctx.Request.Scheme;
    }
}
