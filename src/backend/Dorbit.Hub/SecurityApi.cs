namespace Dorbit.Hub;

public static class SecurityApi
{
    public sealed record MfaBegin(string Password);
    public sealed record MfaCode(string Code);
    public sealed record MfaDisable(string Password, string Code);
    public sealed record ContactRequest(string Channel, string Value);
    public sealed record OtpConfirm(string ChallengeId, string Code);
    public sealed record RecoveryRequest(string User, string Channel);
    public sealed record RecoveryConfirm(string ChallengeId, string Code, string NewPassword, string? MfaCode);
    public sealed record SecurityEdit(UserSecurityPolicy Policy, AccessGrant[] Access);
    public sealed record Unban(string Ip);

    public static void Map(RouteGroupBuilder api, WebApplication app)
    {
        var users = app.Services.GetRequiredService<UserStore>();
        var roles = app.Services.GetRequiredService<RoleStore>();
        var auth = app.Services.GetRequiredService<AuthenticationService>();
        var totp = app.Services.GetRequiredService<TotpService>();
        var otp = app.Services.GetRequiredService<OtpService>();
        var registry = app.Services.GetRequiredService<TunnelRegistry>();
        bool Allowed(HttpContext ctx, string? permission = null) => auth.Authorized(ctx, roles, permission);
        HubUser Me(HttpContext ctx) => users.Find(auth.Session(ctx)!.User)!;

        api.MapGet("/security/profile", (HttpContext ctx) => !Allowed(ctx) ? Results.StatusCode(403) :
            Results.Ok(new
            {
                Me(ctx).Email,
                Me(ctx).Mobile,
                MfaEnabled = Me(ctx).TotpSecret is not null,
                Me(ctx).Security,
                Me(ctx).ServiceAccess
            }));
        api.MapPost("/security/mfa/setup", (HttpContext ctx, MfaBegin input) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            try
            {
                var setup = totp.Begin(Me(ctx), input.Password);
                return Results.Ok(new
                {
                    setup.Secret,
                    setup.Uri
                });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/security/mfa/enable", (HttpContext ctx, MfaCode input) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            try
            {
                var name = Me(ctx).Name;
                var codes = totp.Enable(name, input.Code);
                auth.RevokeAll(name);
                registry.Revoke(name);
                return Results.Ok(new
                {
                    RecoveryCodes = codes
                });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/security/mfa/disable", (HttpContext ctx, MfaDisable input) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            try
            {
                var name = Me(ctx).Name;
                totp.Disable(name, input.Password, input.Code);
                auth.RevokeAll(name);
                registry.Revoke(name);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/security/contact/request", async (HttpContext ctx, ContactRequest input) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            try
            {
                return Results.Ok(new
                {
                    ChallengeId = await otp.RequestContactAsync(Me(ctx), input.Channel, input.Value, ctx.RequestAborted)
                });
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
            catch (NotificationException) { return Results.Problem("Contact delivery is unavailable.", statusCode: 503); }
        });
        api.MapPost("/security/contact/confirm", (HttpContext ctx, OtpConfirm input) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            try
            {
                otp.ConfirmContact(Me(ctx).Name, input.ChallengeId, input.Code);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/recovery/request", async (HttpContext ctx, RecoveryRequest input) =>
        {
            if (!AuthenticationService.SameOrigin(ctx))
                return Results.StatusCode(403);
            return Results.Ok(new
            {
                ChallengeId = await otp.RequestRecoveryAsync(input.User, input.Channel, ctx.RequestAborted),
                Message = "If an enabled account has this verified contact, a code will be sent."
            });
        });
        api.MapPost("/recovery/confirm", (HttpContext ctx, RecoveryConfirm input) =>
        {
            if (!AuthenticationService.SameOrigin(ctx))
                return Results.StatusCode(403);
            try
            {
                otp.Recover(input.ChallengeId, input.Code, input.NewPassword, input.MfaCode);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapPost("/logout-all", (HttpContext ctx) =>
        {
            if (!Allowed(ctx))
                return Results.StatusCode(403);
            var name = Me(ctx).Name;
            auth.RevokeAll(name);
            registry.Revoke(name);
            ctx.Response.Cookies.Delete("dorbit-admin", new CookieOptions { Path = "/api" });
            return Results.Ok();
        });
        api.MapGet("/security/bans", (HttpContext ctx, LoginGuard guard, AntiDos dos) =>
            !Allowed(ctx, "users.manage") ? Results.StatusCode(403) : Results.Ok(new
            {
                Login = guard.Bans(),
                AntiDos = dos.Bans()
            }));
        api.MapPost("/security/unban", (HttpContext ctx, Unban input, LoginGuard guard, AntiDos dos) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            if (!System.Net.IPAddress.TryParse(input.Ip, out var address))
                return Results.BadRequest(new
                {
                    error = "Invalid IP."
                });
            var ip = (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
            guard.Unban(ip);
            dos.Unban(ip);
            return Results.Ok();
        });
        api.MapPut("/users/{name}/security", (HttpContext ctx, string name, SecurityEdit input) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            try
            {
                users.UpdateSecurity(name, input.Policy, input.Access);
                auth.RevokeAll(name);
                registry.Revoke(name);
                return Results.Ok();
            }
            catch (ArgumentException e) { return Results.BadRequest(new { error = e.Message }); }
        });
        api.MapGet("/users/{name}/sessions", (HttpContext ctx, string name) =>
            !Allowed(ctx, "users.manage") ? Results.StatusCode(403) : Results.Ok(auth.Active(name)
                .Select(s => new { s.Id, s.Created, s.Expires, s.LastActivity, s.Ip, s.Label })));
        api.MapDelete("/users/{name}/sessions", (HttpContext ctx, string name) =>
        {
            if (!Allowed(ctx, "users.manage"))
                return Results.StatusCode(403);
            auth.RevokeAll(name);
            registry.Revoke(name);
            return Results.Ok();
        });
    }
}
