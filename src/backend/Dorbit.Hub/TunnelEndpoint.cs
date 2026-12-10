using System.Net;
using Dorbit.Hub.Transport;
using Microsoft.AspNetCore.Http.Features;
using Yarp.ReverseProxy.Forwarder;

namespace Dorbit.Hub;

internal static class TunnelEndpoint
{
    public static async Task HandleAsync(HttpContext ctx, string id, TunnelRegistry registry, IHttpForwarder forwarder, AuthenticationService auth)
    {
        if (!registry.Tunnels.TryGetValue(id, out var session))
        {
            ctx.Response.StatusCode = 404;
            return;
        }
        if (!auth.CanPublish(session.User) || (session.TokenId is { } token && !auth.IsActive(token)))
        {
            registry.Remove(session);
            ctx.Response.StatusCode = 403;
            return;
        }
        var raw = ctx.WebSockets.IsWebSocketRequest && ctx.Request.Headers["X-Dorbit-Transport"] == "tcp-v1";
        if (raw && ctx.Request.Path.Value!.TrimEnd('/') != $"/tunnels/{id}")
        {
            ctx.Response.StatusCode = 400;
            return;
        }
        var stream = new PendingStream(session);
        lock (session.Streams)
        {
            if (session.Streams.Count >= 128)
            {
                ctx.Response.StatusCode = 429;
                return;
            }
            session.Streams[stream.Id] = stream;
        }
        registry.Pending[stream.Id] = stream;
        var originalAbort = ctx.RequestAborted;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(originalAbort, session.Stop.Token);
        ctx.RequestAborted = stop.Token;
        try
        {
            var headers = ctx.Request.Headers.Where(h => !h.Key.StartsWith("Sec-WebSocket-", StringComparison.OrdinalIgnoreCase)
                && !new[] { "Host", "Connection", "Upgrade", "X-Dorbit-Transport" }.Contains(h.Key, StringComparer.OrdinalIgnoreCase))
                .ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase);
            if (System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(headers).Length > 12000)
            {
                ctx.Response.StatusCode = 431;
                return;
            }
            await session.SendAsync(new("connect", stream.Id, stream.Token, headers), stop.Token);
            var ready = await stream.Ready.Task.WaitAsync(TimeSpan.FromSeconds(20), stop.Token);
            if (ready.Socket is null)
            {
                ctx.Response.StatusCode = ready.Status;
                return;
            }
            if (raw)
            {
                using var consumer = await ctx.WebSockets.AcceptWebSocketAsync();
                await Wire.RelayAsync(consumer, ready.Socket, stop.Token);
                return;
            }
            var bodyLimit = ctx.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (bodyLimit is { IsReadOnly: false })
                bodyLimit.MaxRequestBodySize = null;
            // A fresh handler/stream per request prevents pooling across different admission headers.
            var connected = 0;
            using var client = new HttpMessageInvoker(new SocketsHttpHandler
            {
                UseProxy = false,
                UseCookies = false,
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                ConnectCallback = (_, _) => Interlocked.Exchange(ref connected, 1) == 0
                    ? ValueTask.FromResult<Stream>(new TunnelWebSocketStream(ready.Socket))
                    : ValueTask.FromException<Stream>(new IOException("Tunnel request cannot be retried."))
            });
            var config = new ForwarderRequestConfig
            {
                Version = HttpVersion.Version11,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                ActivityTimeout = Timeout.InfiniteTimeSpan,
                AllowResponseBuffering = false
            };
            await forwarder.SendAsync(ctx, "http://localhost/", client, config, new TunnelTransformer($"/tunnels/{id}"));
        }
        catch (TimeoutException) { if (!ctx.Response.HasStarted) ctx.Response.StatusCode = 504; }
        finally
        {
            ctx.RequestAborted = originalAbort;
            registry.Pending.TryRemove(stream.Id, out _);
            session.Streams.TryRemove(stream.Id, out _);
            stream.Done.TrySetResult();
        }
    }

    private sealed class TunnelTransformer(string prefix) : HttpTransformer
    {
        public override async ValueTask<bool> TransformResponseAsync(HttpContext context, HttpResponseMessage? proxyResponse, CancellationToken ct)
        {
            var result = await base.TransformResponseAsync(context, proxyResponse, ct);
            context.Response.Headers.Remove("Clear-Site-Data");
            var cookies = context.Response.Headers.SetCookie.Where(cookie =>
                cookie is not null && !cookie.TrimStart().StartsWith("dorbit-admin=", StringComparison.OrdinalIgnoreCase)).ToArray();
            context.Response.Headers.SetCookie = cookies;
            return result;
        }

        public override async ValueTask TransformRequestAsync(HttpContext context, HttpRequestMessage proxyRequest, string destinationPrefix, CancellationToken ct)
        {
            await base.TransformRequestAsync(context, proxyRequest, destinationPrefix, ct);
            // RawTarget retains encoded slashes, repeated query keys and original percent escaping.
            var target = context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? context.Request.Path + context.Request.QueryString;
            if (!target.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                target = context.Request.Path.ToUriComponent() + context.Request.QueryString;
            var relative = target[prefix.Length..];
            if (relative.Length == 0 || relative[0] == '?')
                relative = "/" + relative;
            proxyRequest.RequestUri = new Uri(destinationPrefix.TrimEnd('/') + relative,
                new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
            proxyRequest.Headers.Host = context.Request.Host.Value;
            proxyRequest.Headers.Remove("X-Dorbit-Transport");
        }
    }
}
