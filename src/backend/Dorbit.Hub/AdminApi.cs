namespace Dorbit.Hub;

public static class AdminApi
{
    public sealed record Login(string User, string Password, string? MfaCode = null);
    public sealed record PasswordChange(string CurrentPassword, string NewPassword);
    public sealed record UserEdit(int MaxTunnels, bool Enabled);
    public sealed record UserCreate(string Name, int MaxTunnels, bool Enabled = true);
    public sealed record RoleEdit(string Name, string[] Permissions);
    public sealed record RoleAssignment(string[] Roles, AccessGrant[]? Access = null);
    public sealed record TokenCreate(string? Label, int? LifetimeMinutes = null, bool Unlimited = false);
    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api").AddEndpointFilter(app.Services.GetRequiredService<AntiDos>());
        SecurityApi.Map(api, app);
        var users = app.Services.GetRequiredService<UserStore>();
        var roles = app.Services.GetRequiredService<RoleStore>();
        var auth = app.Services.GetRequiredService<AuthenticationService>();
        var registry = app.Services.GetRequiredService<TunnelRegistry>();
        bool Allowed(HttpContext ctx, string? permission = null, bool password = false) => auth.Authorized(ctx, roles, permission, password);
        string Me(HttpContext ctx) => auth.Session(ctx)!.User;
        api.MapPost("/login", (HttpContext ctx, Login input) =>
        {
            if (!AuthenticationService.SameOrigin(ctx))
                return Results.StatusCode(403);
            var result = auth.Login(input.User, input.Password, AuthenticationService.Ip(ctx), input.MfaCode);
            if (result.RetryAfter > 0)
            {
                ctx.Response.Headers.RetryAfter = result.RetryAfter.ToString();
                return Results.StatusCode(429);
            }
            if (result.User is not { } user)
                return Results.Unauthorized();
            try
            {
                var (token, session) = result.Session is { } existing ? (result.Token!, existing) : auth.Issue(user, AuthenticationService.Ip(ctx));
                AuthenticationService.Cookie(ctx, token, session);
                return Results.Ok(new
                {
                    user.Name,
                    user.MustChangePassword,
                    Token = token,
                    session.Expires
                });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapGet("/session", (HttpContext ctx) =>
        {
            var s = auth.Session(ctx);
            return s is null ? Results.Unauthorized() : Results.Ok(new
            {
                s.User,
                s.Csrf,
                s.Id,
                s.Expires,
                users.Find(s.User)!.MustChangePassword,
                Roles = users.Find(s.User)!.Roles,
                Permissions = roles.Effective(users.Find(s.User)!)
            });
        });
        api.MapPost("/logout", (HttpContext ctx) =>
        {
            if (!Allowed(ctx, password: true))
                return Results.StatusCode(403);
            var s = auth.Session(ctx)!;
            auth.Revoke(s.User, s.Id);
            registry.RevokeToken(s.Id);
            ctx.Response.Cookies.Delete("dorbit-admin", new CookieOptions { Path = "/api" });
            return Results.Ok();
        });
        api.MapPost("/password", (HttpContext ctx, PasswordChange input) =>
        {
            if (!Allowed(ctx, password: true))
                return Results.StatusCode(403);
            var name = Me(ctx);
            try
            {
                users.ChangePassword(name, input.CurrentPassword, input.NewPassword);
                registry.Revoke(name);
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            ctx.Response.Cookies.Delete("dorbit-admin", new CookieOptions { Path = "/api" });
            return Results.Ok();
        });
        api.MapGet("/tokens", (HttpContext ctx) => !Allowed(ctx) ? Results.StatusCode(403) : Results.Ok(auth.Active(Me(ctx))
            .Select(s => new { s.Id, s.Created, s.Expires, s.LastActivity, s.Ip, s.Label, Current = s.Id == auth.Session(ctx)!.Id })));
        api.MapPost("/tokens", (HttpContext ctx, TokenCreate input) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            try
            {
                var (token, session) = auth.Issue(users.Find(Me(ctx))!, AuthenticationService.Ip(ctx), input.Label ?? "CLI", input.LifetimeMinutes, input.Unlimited);
                return Results.Ok(new
                {
                    Token = token,
                    session.Id,
                    session.Expires
                });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapDelete("/tokens/{id}", (HttpContext ctx, string id) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            if (!auth.Revoke(Me(ctx), id))
                return Results.NotFound();
            registry.RevokeToken(id);
            return Results.Ok();
        });
        api.MapGet("/roles", (HttpContext ctx) => !Allowed(ctx, "roles.manage") ? Results.StatusCode(403) : Results.Ok(new { Roles = roles.All(), Permissions = RoleStore.Permissions }));
        api.MapPost("/roles", (HttpContext ctx, RoleEdit input) =>
        {
            if (!Allowed(ctx, "roles.manage"))
                return Results.StatusCode(403);
            try
            {
                roles.Upsert(input.Name, input.Permissions);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapDelete("/roles/{name}", (HttpContext ctx, string name) =>
        {
            if (!Allowed(ctx, "roles.manage"))
                return Results.StatusCode(403);
            try
            {
                return roles.Delete(name, users) ? Results.Ok() : Results.NotFound();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/users/{name}/roles", (HttpContext ctx, string name, RoleAssignment input) =>
        {
            if (!Allowed(ctx, "roles.manage"))
                return Results.StatusCode(403);
            try
            {
                users.AssignRoles(name, roles.Validate(input.Roles), input.Access);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapGet("/users", (HttpContext ctx) =>
        {
            if (!Allowed(ctx, "users.manage") && !Allowed(ctx, "roles.manage"))
                return Results.StatusCode(403);
            return Results.Ok(users.All().Select(u => new { u.Name, u.MaxTunnels, u.Enabled, u.Admin, u.Roles, u.RoleAccess, u.Security, u.ServiceAccess, MfaEnabled = u.TotpSecret is not null, ActiveTunnels = registry.Tunnels.Values.Count(t => t.User.Name == u.Name) }));
        });
        api.MapPut("/users/{name}", (HttpContext ctx, string name, UserEdit input) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            if (users.Find(name) is null)
                return Results.NotFound();
            try
            {
                users.Upsert(name, null, input.MaxTunnels, input.Enabled);
                registry.Revoke(name);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/users", (HttpContext ctx, UserCreate input) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            ctx.Response.Headers.CacheControl = "no-store";
            try
            {
                return Results.Ok(new
                {
                    input.Name,
                    Password = users.CreateWithGeneratedPassword(input.Name, input.MaxTunnels, input.Enabled)
                });
            }
            catch (InvalidOperationException e) { return Results.Conflict(new { error = e.Message }); }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/users/{name}/reset-password", (HttpContext ctx, string name) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            ctx.Response.Headers.CacheControl = "no-store";
            try
            {
                var password = users.ResetPassword(name);
                if (password is null)
                    return Results.NotFound();
                registry.Revoke(name);
                return Results.Ok(new
                {
                    Name = name,
                    Password = password
                });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapDelete("/users/{name}", (HttpContext ctx, string name) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            try
            {
                if (!users.Delete(name))
                    return Results.NotFound();
                registry.Revoke(name);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapGet("/tunnels", (HttpContext ctx) => !Allowed(ctx) ? Results.StatusCode(403) : Results.Ok(registry.Tunnels.Values
            .Where(s => s.User.Name == Me(ctx) || roles.Effective(users.Find(Me(ctx))!).Contains("tunnels.view"))
            .Select(s => new { s.Id, User = s.User.Name, s.PublicIp, s.Port, Streams = s.Streams.Count })));
        api.MapDelete("/tunnels/{id}", (HttpContext ctx, string id) =>
        {
            if (!Allowed(ctx, "tunnels.manage"))
                return Results.StatusCode(403);
            if (!registry.Tunnels.TryGetValue(id, out var session))
                return Results.NotFound();
            registry.Remove(session);
            return Results.Ok();
        });
        api.MapGet("/usage", (HttpContext ctx, UsageStore usage) => !Allowed(ctx) ? Results.StatusCode(403) : Results.Ok(usage.Snapshot(Me(ctx))));
        api.MapGet("/statistics", (HttpContext ctx, UsageStore usage) => !Allowed(ctx, "statistics.view") ? Results.StatusCode(403) : Results.Ok(usage.Snapshot()));
    }
}
