using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Routing;

namespace Dorbit.Hub;

public sealed record AntiDosBan(string Ip, string Url, string ControllerName, string ActionName, string HttpMethod, DateTimeOffset Until);

// Both MVC action filters and Minimal API endpoint filters share the same limiter.
public sealed class AntiDos(TimeProvider clock, SecurityOptions options, ILogger<AntiDos> logger) : IAsyncActionFilter, IEndpointFilter
{
    private sealed class Window
    {
        public int Count;
        public DateTimeOffset Start;
        public DateTimeOffset Until;
    }
    private readonly Dictionary<(string Ip, string Url, string Controller, string Action, string Method), Window> windows = new();
    private readonly object gate = new();

    public int Check(HttpContext context, string? controller = null, string? action = null)
    {
        // Use the canonical route URL so changing case, IDs or query strings cannot evade the limit.
        var route = (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText ?? context.Request.Path.Value ?? "/";
        controller ??= context.GetEndpoint()?.Metadata.GetMetadata<ControllerActionDescriptor>()?.ControllerName ?? route.Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "root";
        action ??= context.GetEndpoint()?.Metadata.GetMetadata<ControllerActionDescriptor>()?.ActionName ?? route;
        var key = (AuthenticationService.Ip(context), route.ToLowerInvariant(), controller.ToLowerInvariant(), action.ToLowerInvariant(), context.Request.Method.ToUpperInvariant());
        var sensitive = !HttpMethods.IsGet(context.Request.Method) || route.StartsWith("/provider", StringComparison.OrdinalIgnoreCase);
        var limit = sensitive ? options.SensitiveRequests : options.AntiDosRequests;
        lock (gate)
        {
            var now = clock.GetUtcNow();
            foreach (var expired in windows.Where(p => p.Value.Until <= now && p.Value.Start.AddSeconds(options.AntiDosWindowSeconds) <= now).Select(p => p.Key).ToArray())
                windows.Remove(expired);
            if (!windows.TryGetValue(key, out var window))
                windows[key] = window = new()
                {
                    Start = now
                };
            if (window.Until > now)
                return (int)Math.Ceiling((window.Until - now).TotalSeconds);
            if (++window.Count <= limit)
                return 0;
            window.Until = now.AddSeconds(options.AntiDosBlockSeconds);
            logger.LogWarning("AntiDos blocked {Ip} for {Method} {Url}, controller {Controller}, action {Action}", key.Item1, key.Item5, key.Item2, key.Item3, key.Item4);
            return options.AntiDosBlockSeconds;
        }
    }
    public AntiDosBan[] Bans()
    {
        lock (gate)
            return windows.Where(p => p.Value.Until > clock.GetUtcNow()).Select(p =>
            new AntiDosBan(p.Key.Ip, p.Key.Url, p.Key.Controller, p.Key.Action, p.Key.Method, p.Value.Until)).ToArray();
    }
    public void Unban(string ip)
    {
        lock (gate)
            foreach (var key in windows.Keys.Where(k => k.Ip == ip).ToArray())
                windows.Remove(key);
        logger.LogInformation("AntiDos bans released for {Ip}", ip);
    }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var seconds = Check(context.HttpContext);
        if (seconds == 0)
            return await next(context);
        context.HttpContext.Response.Headers.RetryAfter = seconds.ToString();
        return Results.StatusCode(429);
    }
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        var seconds = Check(context.HttpContext, context.ActionDescriptor.RouteValues["controller"], context.ActionDescriptor.RouteValues["action"]);
        if (seconds == 0)
        {
            await next();
            return;
        }
        context.HttpContext.Response.Headers.RetryAfter = seconds.ToString();
        context.Result = new StatusCodeResult(429);
    }
}
