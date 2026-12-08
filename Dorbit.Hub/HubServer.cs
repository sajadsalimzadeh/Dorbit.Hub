using System.Net;
using System.Net.WebSockets;
using System.Text;
using System.Threading.RateLimiting;
using Dorbit.Hub.Transport;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Yarp.ReverseProxy.Forwarder;

namespace Dorbit.Hub;

public sealed record HubServerOptions(string Urls, string DataDirectory, string? PublicUrl = null, string? TrustedProxy = null);
public static class HubServer
{
    public static WebApplication Create(HubServerOptions options)
    {
        if (options.PublicUrl is not null) _ = Wire.WebSocketUri(new Uri(options.PublicUrl), "/");
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls(options.Urls);
        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 16384);
        builder.Services.AddSingleton(new UserStore(Path.Combine(options.DataDirectory, "users.json")));
        builder.Services.AddSingleton<TunnelRegistry>();
        builder.Services.AddHttpForwarder();
        builder.Services.AddRateLimiter(o =>
        {
            o.AddPolicy("auth", context => RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 12, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
            o.RejectionStatusCode = 429;
        });
        if (options.TrustedProxy is not null)
            builder.Services.Configure<ForwardedHeadersOptions>(o =>
            {
                o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
                o.KnownProxies.Add(IPAddress.Parse(options.TrustedProxy));
            });
        var app = builder.Build();
        if (options.TrustedProxy is not null) app.UseForwardedHeaders();
        app.UseRateLimiter();
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(15), KeepAliveTimeout = TimeSpan.FromSeconds(15) });
        app.Use(async (context, next) =>
        {
            if (!context.Request.Path.StartsWithSegments("/tunnels"))
            {
                context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                context.Response.Headers["Referrer-Policy"] = "no-referrer";
                context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'";
            }
            try { await next(); }
            catch (Exception e) when (e is WebSocketException or OperationCanceledException or IOException)
            { if (!context.Response.HasStarted) context.Response.StatusCode = 502; }
        });
        // Embedded assets keep the administration panel available in a single-file deployment.
        foreach (var (route, file, contentType) in new[]
        {
            ("/", "index.html", "text/html; charset=utf-8"), ("/index.html", "index.html", "text/html; charset=utf-8"),
            ("/admin.js", "admin.js", "text/javascript; charset=utf-8"), ("/style.css", "style.css", "text/css; charset=utf-8")
        })
            app.MapMethods(route, ["GET", "HEAD"], () => Results.Stream(
                typeof(HubServer).Assembly.GetManifestResourceStream($"Dorbit.Hub.wwwroot.{file}")
                    ?? throw new InvalidOperationException("Embedded admin asset is missing."), contentType));
        AdminApi.Map(app);
        app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
        app.MapGet("/provider/{port:int}", async (HttpContext ctx, int port, UserStore users, TunnelRegistry registry) =>
        {
            if (port is < 1 or > 65535 || !ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = 400; return; }
            var credential = Basic(ctx.Request.Headers.Authorization.ToString());
            var user = credential is { } c ? users.Authenticate(c.User, c.Password) : null;
            if (user is null) { ctx.Response.StatusCode = 401; return; }
            if (user.MustChangePassword) { ctx.Response.StatusCode = 403; return; }
            var ip = ctx.Connection.RemoteIpAddress ?? IPAddress.None;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            var id = Wire.TunnelId(ip.ToString(), port, user.Name);
            if (registry.RegistrationError(id, user) is { } error)
            { ctx.Response.Headers["X-Dorbit-Error"] = error; ctx.Response.StatusCode = 409; return; }
            using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
            var session = new TunnelSession(id, user, socket);
            if (!registry.Register(session, () => users.Find(user.Name) is { Enabled: true } current && current.Stamp == user.Stamp))
            { session.Dispose(); return; }
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted, session.Stop.Token);
            try
            {
                var server = new Uri(options.PublicUrl ?? $"{ctx.Request.Scheme}://{ctx.Request.Host}");
                var address = Wire.WebSocketUri(server, $"/tunnels/{id}");
                var baseAddress = new UriBuilder(address) { Scheme = address.Scheme == "wss" ? "https" : "http" }.Uri.ToString() + "/";
                await session.SendAsync(new("registered", id, Address: address.ToString(), BaseAddress: baseAddress), stop.Token);
                while (await Wire.ReceiveAsync(socket, stop.Token) is { } message)
                    if (message.Type == "reject" && message.Id is not null && session.Streams.TryGetValue(message.Id, out var stream))
                        stream.Ready.TrySetResult((null, message.Status is 401 or 403 or 409 ? message.Status : 502));
            }
            finally { registry.Remove(session); }
        }).RequireRateLimiting("auth");

        app.Map("/tunnels/{id}/{**path}", TunnelEndpoint.HandleAsync);

        app.MapGet("/relay/{id}", async (HttpContext ctx, string id, TunnelRegistry registry) =>
        {
            if (!ctx.WebSockets.IsWebSocketRequest || !registry.Pending.TryGetValue(id, out var stream)
                || !FixedEquals(ctx.Request.Headers.Authorization.ToString(), $"Bearer {stream.Token}"))
            { ctx.Response.StatusCode = 401; return; }
            if (Interlocked.Exchange(ref stream.Claimed, 1) != 0) { ctx.Response.StatusCode = 409; return; }
            using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
            if (!stream.Ready.TrySetResult((socket, 200))) return;
            await stream.Done.Task.WaitAsync(ctx.RequestAborted);
        });
        app.Lifetime.ApplicationStopping.Register(() => { foreach (var s in app.Services.GetRequiredService<TunnelRegistry>().Tunnels.Values) s.Dispose(); });
        return app;
    }

    internal static bool FixedEquals(string a, string b) => System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
    private static (string User, string Password)? Basic(string value)
    {
        if (!value.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)) return null;
        try
        {
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(value[6..]));
            var split = text.IndexOf(':');
            return split > 0 ? (text[..split], text[(split + 1)..]) : null;
        }
        catch (FormatException) { return null; }
    }
}
