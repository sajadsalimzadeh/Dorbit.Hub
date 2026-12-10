using System.Net;
using System.Net.WebSockets;
using System.Text;
using Dorbit.Hub.Transport;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.DataProtection;
using Yarp.ReverseProxy.Forwarder;

namespace Dorbit.Hub;

public sealed record HubServerOptions(string Urls, string DataDirectory, string? PublicUrl = null, string? TrustedProxy = null, SecurityOptions? Security = null);
public static class HubServer
{
    public static WebApplication Create(HubServerOptions options)
    {
        var publicUrls = Values(options.PublicUrl).Select(value => new Uri(value)).ToArray();
        foreach (var url in publicUrls)
            _ = Wire.WebSocketUri(url, "/");
        var trustedProxies = Values(options.TrustedProxy).Select(IPAddress.Parse).ToArray();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            WebRootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot")
        });
        builder.Configuration.AddJsonFile("custom.json", optional: true, reloadOnChange: false).AddEnvironmentVariables();
        var security = options.Security ?? builder.Configuration.GetSection("Security").Get<SecurityOptions>() ?? new();
        security.Validate();
        var notifications = builder.Configuration.GetSection("Notifications").Get<NotificationOptions>() ?? new();
        builder.Services.AddSingleton(security);
        if (security.AllowedPanelOrigins.Length > 0)
            builder.Services.AddCors(cors => cors.AddPolicy("Panel", policy =>
                policy.WithOrigins(security.AllowedPanelOrigins)
                    .WithMethods("GET", "POST", "PUT", "DELETE")
                    .WithHeaders("Content-Type", "Authorization", "X-CSRF", "X-Background")
                    .WithExposedHeaders("Retry-After")
                    .AllowCredentials()));
        builder.Services.ConfigureHttpJsonOptions(json => json.SerializerOptions.UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow);
        builder.Services.AddSingleton(notifications);
        builder.WebHost.UseUrls(options.Urls);
        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 32768);
        builder.Services.AddSingleton(new UserStore(Path.Combine(options.DataDirectory, "users.json"), security));
        var keys = Directory.CreateDirectory(Path.Combine(options.DataDirectory, "protection-keys"));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(keys.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        builder.Services.AddDataProtection().SetApplicationName("Dorbit.Hub").PersistKeysToFileSystem(keys);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<LoginGuard>();
        builder.Services.AddSingleton<AntiDos>();
        builder.Services.AddSingleton<TotpService>();
        builder.Services.AddSingleton<OtpService>();
        // A dedicated client has no request-URL logging: Kavenegar places its API key in the URL.
        builder.Services.AddSingleton(new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) });
        builder.Services.AddSingleton<ISmsProvider, MelipayamakProvider>();
        builder.Services.AddSingleton<ISmsProvider, KavenegarProvider>();
        builder.Services.AddSingleton<IEmailProvider, SmtpProvider>();
        builder.Services.AddSingleton<IEmailProvider, SendGridProvider>();
        builder.Services.AddSingleton<NotificationService>();
        builder.Services.AddSingleton<INotificationService>(sp => sp.GetRequiredService<NotificationService>());
        builder.Services.AddSingleton(new RoleStore(options.DataDirectory));
        builder.Services.AddSingleton(sp => new AuthenticationService(options.DataDirectory, sp.GetRequiredService<UserStore>(), sp.GetRequiredService<LoginGuard>(), sp.GetRequiredService<TimeProvider>(),
            security, sp.GetRequiredService<TotpService>(), sp.GetRequiredService<ILogger<AuthenticationService>>()));
        builder.Services.AddSingleton(sp => new UsageStore(options.DataDirectory, sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<AuthenticationService>()));
        builder.Services.AddHostedService<HubMaintenance>();
        builder.Services.AddSingleton<TunnelRegistry>();
        builder.Services.AddHttpForwarder();
        if (trustedProxies.Length > 0)
            builder.Services.Configure<ForwardedHeadersOptions>(o =>
            {
                o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
                o.KnownProxies.Clear();
                o.KnownIPNetworks.Clear();
                foreach (var proxy in trustedProxies)
                    o.KnownProxies.Add(proxy);
            });
        var app = builder.Build();
        if (security.JwtSecret == SecurityOptions.DefaultJwtSecret)
            app.Logger.LogWarning("Security:JwtSecret is using the public default placeholder. Configure a private signing key before production; token issuance remains enabled.");
        app.Services.GetRequiredService<NotificationService>().WarnConfiguration();
        if (trustedProxies.Length == 0)
            app.Logger.LogWarning("No trusted proxy configured. Forwarded client IPs are ignored; behind nginx set --trusted-proxy to its IP.");
        if (trustedProxies.Length > 0)
            app.UseForwardedHeaders();
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(15), KeepAliveTimeout = TimeSpan.FromSeconds(15) });
        app.Use(async (context, next) =>
        {
            if (!context.Request.Path.StartsWithSegments("/tunnels"))
            {
                context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                context.Response.Headers["Referrer-Policy"] = "no-referrer";
                context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
                context.Response.Headers["X-Frame-Options"] = "DENY";
            }
            else
            {
                // Published applications share this host but must never share the panel's origin privileges.
                context.Response.OnStarting(() =>
                {
                    context.Response.Headers.Append("Content-Security-Policy", "sandbox allow-scripts allow-forms allow-popups allow-downloads");
                    return Task.CompletedTask;
                });
            }
            if (context.Request.Path.StartsWithSegments("/api"))
                context.Response.Headers.CacheControl = "no-store";
            try
            {
                await next();
            }
            catch (Exception e) when (e is WebSocketException or OperationCanceledException or IOException)
            {
                if (!context.RequestAborted.IsCancellationRequested)
                    app.Logger.LogWarning("Request transport failed ({Failure}) for {Method} {Route}", e.GetType().Name, context.Request.Method, context.GetEndpoint()?.DisplayName);
                if (!context.Response.HasStarted)
                    context.Response.StatusCode = 502;
            }
            finally
            {
                if (context.Request.Path.StartsWithSegments("/api") && !HttpMethods.IsGet(context.Request.Method))
                    app.Logger.LogInformation("Security audit: {Method} {Route}, actor {User}, IP {Ip}, status {Status}",
                        context.Request.Method, context.GetEndpoint()?.DisplayName,
                        app.Services.GetRequiredService<AuthenticationService>().Session(context)?.User ?? "anonymous",
                        AuthenticationService.Ip(context), context.Response.StatusCode);
            }
        });
        if (security.AllowedPanelOrigins.Length > 0)
            app.UseCors("Panel");
        app.UseDefaultFiles();
        app.UseStaticFiles(new StaticFileOptions
        {
            OnPrepareResponse = context =>
            {
                if (context.File.Name.EndsWith(".appsettings.json", StringComparison.OrdinalIgnoreCase))
                    context.Context.Response.Headers.CacheControl = "no-store";
            }
        });
        AdminApi.Map(app);
        app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
        app.MapGet("/provider/{port:int}", async (HttpContext ctx, int port, UserStore users, TunnelRegistry registry, AuthenticationService auth, UsageStore usage) =>
        {
            if (port is < 1 or > 65535 || !ctx.WebSockets.IsWebSocketRequest)
            {
                ctx.Response.StatusCode = 400;
                return;
            }
            var header = ctx.Request.Headers.Authorization.ToString();
            var credential = Basic(header);
            var bearer = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..] : null;
            var bearerSession = auth.Validate(bearer, AuthenticationService.Ip(ctx), touch: false);
            var result = auth.Login(credential?.User ?? bearerSession?.User ?? "", credential?.Password ?? bearer ?? "", AuthenticationService.Ip(ctx));
            if (result.RetryAfter > 0)
            {
                ctx.Response.Headers.RetryAfter = result.RetryAfter.ToString();
                ctx.Response.StatusCode = 429;
                return;
            }
            var user = result.User;
            if (user is null)
            {
                ctx.Response.StatusCode = 401;
                return;
            }
            if (user.MustChangePassword)
            {
                ctx.Response.StatusCode = 403;
                return;
            }
            if (!auth.CanPublish(user))
            {
                ctx.Response.StatusCode = 403;
                return;
            }
            var ip = ctx.Connection.RemoteIpAddress ?? IPAddress.None;
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();
            var id = Wire.TunnelId(ip.ToString(), port, user.Name);
            if (registry.RegistrationError(id, user) is { } error)
            {
                ctx.Response.Headers["X-Dorbit-Error"] = error;
                ctx.Response.StatusCode = 409;
                return;
            }
            AccessSession access;
            try
            {
                access = result.Session ?? auth.Issue(user, ip.ToString(), "CLI").Session;
            }
            catch (ArgumentException) { ctx.Response.StatusCode = 409; ctx.Response.Headers["X-Dorbit-Error"] = "token_limit"; return; }
            using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
            var session = new TunnelSession(id, user, socket, ip.ToString(), port, access.Id);
            if (!registry.Register(session, () => auth.CanPublish(user) && auth.IsActive(access.Id)))
            {
                session.Dispose();
                return;
            }
            usage.Record(session);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted, session.Stop.Token);
            try
            {
                var requestServer = new Uri($"{ctx.Request.Scheme}://{ctx.Request.Host}");
                var server = publicUrls.FirstOrDefault(url => string.Equals(url.Authority, requestServer.Authority, StringComparison.OrdinalIgnoreCase))
                    ?? publicUrls.FirstOrDefault() ?? requestServer;
                var address = Wire.WebSocketUri(server, $"/tunnels/{id}");
                var baseAddress = new UriBuilder(address) { Scheme = address.Scheme == "wss" ? "https" : "http" }.Uri.ToString() + "/";
                await session.SendAsync(new("registered", id, Address: address.ToString(), BaseAddress: baseAddress), stop.Token);
                while (await Wire.ReceiveAsync(socket, stop.Token) is { } message)
                    if (message.Type == "reject" && message.Id is not null && session.Streams.TryGetValue(message.Id, out var stream))
                        stream.Ready.TrySetResult((null, message.Status is 401 or 403 or 409 ? message.Status : 502));
            }
            finally
            {
                registry.Remove(session);
                // Password-based CLI sessions exist only for the lifetime of their connection.
                if (result.Session is null)
                    auth.Revoke(user.Name, access.Id);
            }
        }).AddEndpointFilter(app.Services.GetRequiredService<AntiDos>());

        app.Map("/tunnels/{id}/{**path}", TunnelEndpoint.HandleAsync);

        app.MapGet("/relay/{id}", async (HttpContext ctx, string id, TunnelRegistry registry, UsageStore usage) =>
        {
            if (!ctx.WebSockets.IsWebSocketRequest || !registry.Pending.TryGetValue(id, out var stream)
                || !FixedEquals(ctx.Request.Headers.Authorization.ToString(), $"Bearer {stream.Token}"))
            {
                ctx.Response.StatusCode = 401;
                return;
            }
            if (Interlocked.Exchange(ref stream.Claimed, 1) != 0)
            {
                ctx.Response.StatusCode = 409;
                return;
            }
            using var socket = await ctx.WebSockets.AcceptWebSocketAsync();
            using var metered = new MeteredWebSocket(socket, usage, stream.Owner);
            if (!stream.Ready.TrySetResult((metered, 200)))
                return;
            usage.Record(stream.Owner, connections: 1);
            await stream.Done.Task.WaitAsync(ctx.RequestAborted);
        });
        app.Lifetime.ApplicationStopping.Register(() => { foreach (var s in app.Services.GetRequiredService<TunnelRegistry>().Tunnels.Values) s.Dispose(); });
        return app;
    }

    private static string[] Values(string? value)
    {
        if (value is null)
            return [];
        var values = value.Split(';', StringSplitOptions.TrimEntries);
        if (values.Any(string.IsNullOrEmpty))
            throw new ArgumentException("Server option lists must not contain empty values.");
        return values;
    }

    internal static bool FixedEquals(string a, string b) => System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
    private static (string User, string Password)? Basic(string value)
    {
        if (!value.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            return null;
        try
        {
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(value[6..]));
            var split = text.IndexOf(':');
            return split > 0 ? (text[..split], text[(split + 1)..]) : null;
        }
        catch (FormatException) { return null; }
    }
}
