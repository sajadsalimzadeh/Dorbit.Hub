using System.Net;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dorbit.Hub;
using Dorbit.Hub.Transport;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

internal static class HttpProxyChecks
{
    public static async Task RunAsync(Uri hub, UserStore users, Action<bool, string> check, CancellationToken ct)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var backend = builder.Build();
        backend.UseWebSockets();
        var releaseStream = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var encoded = new MemoryStream();
        using (var gzip = new GZipStream(encoded, CompressionMode.Compress, true))
            gzip.Write("compressed-origin-body"u8);
        var compressed = encoded.ToArray();
        backend.Run(async context =>
        {
            if (context.Request.Path == "/chat/room")
            {
                if (context.Request.Headers.Authorization != "Bearer upstream-secret")
                {
                    context.Response.StatusCode = 401;
                    return;
                }
                using var socket = await context.WebSockets.AcceptWebSocketAsync("echo-v1");
                await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new
                {
                    Path = context.Request.Path.Value,
                    Query = context.Request.QueryString.Value,
                    Cookie = context.Request.Headers.Cookie.ToString(),
                    Custom = context.Request.Headers["X-Custom"].ToString()
                }).AsMemory(), WebSocketMessageType.Text, true, context.RequestAborted);
                var buffer = new byte[65536];
                while (true)
                {
                    var message = await socket.ReceiveAsync(buffer.AsMemory(), context.RequestAborted);
                    if (message.MessageType == WebSocketMessageType.Close)
                    {
                        await socket.CloseOutputAsync(socket.CloseStatus ?? WebSocketCloseStatus.NormalClosure, socket.CloseStatusDescription, context.RequestAborted);
                        break;
                    }
                    await socket.SendAsync(buffer.AsMemory(0, message.Count), message.MessageType, message.EndOfMessage, context.RequestAborted);
                }
                return;
            }
            if (context.Request.Path == "/stream")
            {
                context.Response.ContentType = "text/event-stream";
                await context.Response.WriteAsync("data: first\n\n", context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
                await releaseStream.Task.WaitAsync(context.RequestAborted);
                await context.Response.WriteAsync("data: second\n\n", context.RequestAborted);
                return;
            }
            if (context.Request.Path == "/redirect")
            {
                context.Response.StatusCode = 307;
                context.Response.Headers.Location = "/next?q=1";
                return;
            }
            if (context.Request.Path == "/failure")
            {
                context.Response.StatusCode = 422;
                await context.Response.WriteAsync("upstream-error", context.RequestAborted);
                return;
            }
            if (context.Request.Path == "/upload")
            {
                context.Response.ContentType = context.Request.ContentType;
                await context.Request.Body.CopyToAsync(context.Response.Body, context.RequestAborted);
                return;
            }
            if (context.Request.Path == "/head")
            {
                context.Response.ContentLength = 1234;
                context.Response.Headers["X-Upstream"] = "head";
                return;
            }
            if (context.Request.Path == "/compressed")
            {
                context.Response.Headers.ContentEncoding = "gzip";
                context.Response.ContentLength = compressed.Length;
                await context.Response.Body.WriteAsync(compressed, context.RequestAborted);
                return;
            }
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body, context.RequestAborted);
            context.Response.StatusCode = 202;
            context.Response.Headers.Append("Set-Cookie", "first=1; HttpOnly");
            context.Response.Headers.Append("Set-Cookie", "second=2; SameSite=Lax");
            context.Response.Headers.Append("Set-Cookie", "dorbit-admin=forged; Path=/api; HttpOnly");
            context.Response.Headers["Clear-Site-Data"] = "\"cookies\"";
            context.Response.Headers["X-Upstream"] = "origin";
            context.Response.Headers.ContentSecurityPolicy = "default-src 'none'";
            await context.Response.WriteAsJsonAsync(new
            {
                Method = context.Request.Method,
                Target = context.Features.Get<IHttpRequestFeature>()!.RawTarget,
                Host = context.Request.Host.Value,
                Headers = context.Request.Headers.ToDictionary(h => h.Key.ToLowerInvariant(), h => h.Value.ToArray()),
                Body = Convert.ToBase64String(body.ToArray())
            }, context.RequestAborted);
        });
        await backend.StartAsync(ct);
        users.Upsert("http-proxy", "Http-proxy-password-123", 1, true);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var registered = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
        var advertisedBase = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var provider = new ProviderAgent(hub, "http-proxy", "Http-proxy-password-123", new Uri(backend.Urls.Single()).Port)
        {
            Authorize = headers => new(headers.ContainsKey("X-Deny") ? 403 : 200),
            StatusChanged = text =>
            {
                if (text.StartsWith("ws"))
                    registered.TrySetResult(new Uri(text));
                if (text.StartsWith("BASE_URL: "))
                    advertisedBase.TrySetResult(text[10..]);
            }
        };
        var providerTask = provider.RunAsync(stop.Token);
        try
        {
            var socketAddress = await registered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            var baseUrl = new UriBuilder(socketAddress) { Scheme = hub.Scheme }.Uri.ToString().TrimEnd('/');
            check(await advertisedBase.Task.WaitAsync(TimeSpan.FromSeconds(5), ct) == baseUrl + "/", "CLI advertises a ready-to-use HTTP BASE_URL with trailing slash");
            using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, AutomaticDecompression = DecompressionMethods.None });
            foreach (var method in new[] { "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND" })
            {
                using var request = new HttpRequestMessage(new HttpMethod(method), baseUrl + "/api/a%2Fb/%25?q=a%2Bb&q=two&empty=");
                var bytes = Encoding.UTF8.GetBytes("request-body-" + method + "-سلام");
                request.Content = new ByteArrayContent(bytes);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "upstream-secret");
                request.Headers.TryAddWithoutValidation("Cookie", "session=example; theme=dark");
                request.Headers.TryAddWithoutValidation("X-Custom", new[] { "one", "two" });
                using var response = await http.SendAsync(request, ct);
                var result = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
                check(response.StatusCode == HttpStatusCode.Accepted && result.GetProperty("method").GetString() == method
                    && result.GetProperty("body").GetString() == Convert.ToBase64String(bytes), $"HTTP {method}: method and binary body forwarded");
                check(result.GetProperty("target").GetString() == "/api/a%2Fb/%25?q=a%2Bb&q=two&empty=", $"HTTP {method}: escaped path and query preserved");
                var headers = result.GetProperty("headers");
                check(headers.GetProperty("authorization")[0].GetString() == "Bearer upstream-secret"
                    && headers.GetProperty("cookie")[0].GetString() == "session=example; theme=dark"
                    && string.Join(",", headers.GetProperty("x-custom").EnumerateArray().Select(v => v.GetString())).Contains("two")
                    && result.GetProperty("host").GetString() == hub.Authority, $"HTTP {method}: authentication, cookies, custom headers and Host preserved");
                check(response.Headers.GetValues("Set-Cookie").Count() == 2 && response.Headers.GetValues("X-Upstream").Single() == "origin"
                    && response.Headers.GetValues("Content-Security-Policy").Contains("default-src 'none'")
                    && !response.Headers.Contains("Clear-Site-Data")
                    && response.Headers.GetValues("Content-Security-Policy").Any(value => value.StartsWith("sandbox ", StringComparison.Ordinal)),
                    $"HTTP {method}: upstream CSP, origin sandbox and separate cookies preserved");
            }
            foreach (var suffix in new[] { "", "/", "?root=1" })
            {
                using var root = await http.GetAsync(baseUrl + suffix, ct);
                var result = await root.Content.ReadFromJsonAsync<JsonElement>(ct);
                check(result.GetProperty("target").GetString() == (suffix == "?root=1" ? "/?root=1" : "/"), "BASE_URL root forwarded: " + suffix);
            }
            using (var request = new HttpRequestMessage(HttpMethod.Head, baseUrl + "/head"))
            using (var response = await http.SendAsync(request, ct))
                check(response.Content.Headers.ContentLength == 1234 && (await response.Content.ReadAsByteArrayAsync(ct)).Length == 0, "HEAD forwards metadata without a response body");
            using (var response = await http.GetAsync(baseUrl + "/failure", ct))
                check((int)response.StatusCode == 422 && await response.Content.ReadAsStringAsync(ct) == "upstream-error", "Upstream error status and body preserved");
            using (var response = await http.GetAsync(baseUrl + "/redirect", ct))
                check((int)response.StatusCode == 307 && response.Headers.Location?.OriginalString == "/next?q=1", "Redirect is returned without following or rewriting it");
            using (var response = await http.GetAsync(baseUrl + "/compressed", ct))
                check(response.Content.Headers.ContentEncoding.Single() == "gzip" && (await response.Content.ReadAsByteArrayAsync(ct)).SequenceEqual(compressed), "Compressed response and Content-Encoding forwarded unchanged");
            using (var request = new HttpRequestMessage(HttpMethod.Post, baseUrl + "/forbidden"))
            {
                request.Headers.Add("X-Deny", "yes");
                using var response = await http.SendAsync(request, ct);
                check(response.StatusCode == HttpStatusCode.Forbidden, "Provider application policy also protects HTTP requests");
            }
            var upload = RandomNumberGenerator.GetBytes(2 * 1024 * 1024 + 7);
            using (var content = new ByteArrayContent(upload))
            using (var response = await http.PostAsync(baseUrl + "/upload", content, ct))
                check(response.IsSuccessStatusCode && (await response.Content.ReadAsByteArrayAsync(ct)).SequenceEqual(upload), "Upload larger than admin's 16 KiB limit streams intact");
            using (var multipart = new MultipartFormDataContent())
            {
                multipart.Add(new StringContent("form-value"), "field");
                multipart.Add(new ByteArrayContent(new byte[] { 0, 255, 10 }), "file", "test.bin");
                var expected = await multipart.ReadAsByteArrayAsync(ct);
                using var response = await http.PostAsync(baseUrl + "/upload", multipart, ct);
                check((await response.Content.ReadAsByteArrayAsync(ct)).SequenceEqual(expected)
                    && response.Content.Headers.ContentType?.MediaType == "multipart/form-data", "Multipart upload and boundary preserved");
            }
            using (var response = await http.GetAsync(baseUrl + "/stream", HttpCompletionOption.ResponseHeadersRead, ct))
            {
                using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(ct));
                check(await reader.ReadLineAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(5), ct) == "data: first", "SSE first event delivered before upstream finishes");
                releaseStream.TrySetResult();
                check((await reader.ReadToEndAsync(ct)).Contains("data: second"), "SSE subsequent event delivered");
            }
            using (var ws = new ClientWebSocket())
            {
                ws.Options.AddSubProtocol("echo-v1");
                ws.Options.SetRequestHeader("Authorization", "Bearer upstream-secret");
                ws.Options.SetRequestHeader("Cookie", "session=ws");
                ws.Options.SetRequestHeader("X-Custom", "websocket-header");
                await ws.ConnectAsync(new Uri(socketAddress + "/chat/room?q=a%2Bb"), ct);
                var greeting = JsonSerializer.Deserialize<JsonElement>(await ReadMessage(ws, ct));
                check(ws.SubProtocol == "echo-v1" && greeting.GetProperty("Path").GetString() == "/chat/room"
                    && greeting.GetProperty("Query").GetString() == "?q=a%2Bb" && greeting.GetProperty("Cookie").GetString() == "session=ws"
                    && greeting.GetProperty("Custom").GetString() == "websocket-header", "Ordinary WebSocket upgrade forwards path, query, headers and subprotocol");
                foreach (var text in new[] { "hello سلام", "FIN" })
                {
                    await ws.SendAsync(Encoding.UTF8.GetBytes(text).AsMemory(), WebSocketMessageType.Text, true, ct);
                    check(Encoding.UTF8.GetString(await ReadMessage(ws, ct)) == text, "Application WebSocket text message round trip: " + text);
                }
                var payload = RandomNumberGenerator.GetBytes(100003);
                var receiving = ReadMessage(ws, ct);
                await ws.SendAsync(payload.AsMemory(0, 40001), WebSocketMessageType.Binary, false, ct);
                await ws.SendAsync(payload.AsMemory(40001), WebSocketMessageType.Binary, true, ct);
                check((await receiving).SequenceEqual(payload), "Ordinary WebSocket fragmented binary data round trip");
                await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "finished", ct);
                check(ws.CloseStatus == WebSocketCloseStatus.NormalClosure && ws.CloseStatusDescription == "finished", "Application WebSocket close handshake preserved");
            }
            using (var denied = new ClientWebSocket())
            {
                denied.Options.CollectHttpResponseDetails = true;
                denied.Options.AddSubProtocol("echo-v1");
                try
                {
                    await denied.ConnectAsync(new Uri(socketAddress + "/chat/room"), ct);
                    throw new Exception("Upstream authorization bypass");
                }
                catch (WebSocketException) { check(denied.HttpStatusCode == HttpStatusCode.Unauthorized, "Upstream rejects WebSocket before public upgrade"); }
            }
        }
        finally
        {
            releaseStream.TrySetResult();
            await stop.CancelAsync();
            try
            {
                await providerTask;
            }
            catch (OperationCanceledException) { }
            await backend.StopAsync(ct);
        }
    }
    private static async Task<byte[]> ReadMessage(WebSocket socket, CancellationToken ct)
    {
        using var result = new MemoryStream();
        var bytes = new byte[65536];
        while (true)
        {
            var message = await socket.ReceiveAsync(bytes.AsMemory(), ct);
            if (message.MessageType == WebSocketMessageType.Close)
                throw new IOException("Unexpected close.");
            result.Write(bytes, 0, message.Count);
            if (message.EndOfMessage)
                return result.ToArray();
        }
    }
}
