using System.Net.WebSockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;
using System.Text;

namespace Dorbit.Hub.Transport;

public sealed record ControlMessage(string Type, string? Id = null, string? Token = null,
    Dictionary<string, string>? Headers = null, int Status = 0, string? Address = null, string? BaseAddress = null);

public static class Wire
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };
    public static string TunnelId(string publicIp, int port, string user) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{publicIp}\n{port}\n{user.ToLowerInvariant()}")));

    public static Uri WebSocketUri(Uri server, string path)
    {
        if (server.Scheme is not ("http" or "https" or "ws" or "wss"))
            throw new ArgumentException("Server must use http, https, ws or wss.");
        return new UriBuilder(new Uri(server, path)) { Scheme = server.Scheme is "https" or "wss" ? "wss" : "ws" }.Uri;
    }

    public static void Configure(ClientWebSocket socket)
    {
        socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        socket.Options.KeepAliveTimeout = TimeSpan.FromSeconds(15);
    }

    public static Task SendAsync(WebSocket socket, ControlMessage message, CancellationToken ct) =>
        socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(message).AsMemory(), WebSocketMessageType.Text, true, ct).AsTask();

    public static async Task<ControlMessage?> ReceiveAsync(WebSocket socket, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        while (true)
        {
            var result = await socket.ReceiveAsync(chunk.AsMemory(), ct);
            if (result.MessageType == WebSocketMessageType.Close)
                return null;
            if (result.MessageType != WebSocketMessageType.Text || buffer.Length + result.Count > 16384)
                throw new InvalidDataException("Invalid control message.");
            buffer.Write(chunk, 0, result.Count);
            if (result.EndOfMessage)
                return JsonSerializer.Deserialize<ControlMessage>(buffer.ToArray(), JsonOptions)
                ?? throw new InvalidDataException("Empty control message.");
        }
    }

    // Text "FIN" represents a TCP half-close; binary messages carry the unmodified byte stream.
    public static async Task BridgeAsync(WebSocket socket, Stream stream, CancellationToken ct, Action? shutdownSend = null)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var up = TcpToWebSocket();
        var down = WebSocketToTcp();
        var graceful = false;
        try
        {
            var first = await Task.WhenAny(up, down);
            if (await first)
                graceful = await (first == up ? down : up);
        }
        finally
        {
            await stop.CancelAsync();
            if (graceful)
                await FinishAsync(socket);
            else
                socket.Abort();
            try
            {
                await Task.WhenAll(up, down);
            }
            catch (Exception e) when (e is OperationCanceledException or WebSocketException or IOException) { }
        }
        async Task<bool> TcpToWebSocket()
        {
            var bytes = new byte[65536];
            int n;
            while ((n = await stream.ReadAsync(bytes, stop.Token)) != 0)
                await socket.SendAsync(bytes.AsMemory(0, n), WebSocketMessageType.Binary, true, stop.Token);
            await socket.SendAsync("FIN"u8.ToArray().AsMemory(), WebSocketMessageType.Text, true, stop.Token);
            return true;
        }
        async Task<bool> WebSocketToTcp()
        {
            var bytes = new byte[65536];
            while (true)
            {
                var r = await socket.ReceiveAsync(bytes.AsMemory(), stop.Token);
                if (r.MessageType == WebSocketMessageType.Close)
                    return false;
                if (r.MessageType == WebSocketMessageType.Text && r.EndOfMessage && bytes.AsSpan(0, r.Count).SequenceEqual("FIN"u8))
                {
                    shutdownSend?.Invoke();
                    return true;
                }
                if (r.MessageType != WebSocketMessageType.Binary)
                    throw new InvalidDataException("Binary stream required.");
                await stream.WriteAsync(bytes.AsMemory(0, r.Count), stop.Token);
            }
        }
    }

    public static async Task RelayAsync(WebSocket a, WebSocket b, CancellationToken ct)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var first = Copy(a, b);
        var second = Copy(b, a);
        var graceful = false;
        try
        {
            var finished = await Task.WhenAny(first, second);
            if (await finished)
                graceful = await (finished == first ? second : first);
        }
        finally
        {
            await stop.CancelAsync();
            if (graceful)
            {
                await FinishAsync(a);
                await FinishAsync(b);
            }
            else
            {
                a.Abort();
                b.Abort();
            }
            try
            {
                await Task.WhenAll(first, second);
            }
            catch (Exception e) when (e is OperationCanceledException or WebSocketException or IOException) { }
        }
        async Task<bool> Copy(WebSocket source, WebSocket target)
        {
            var bytes = new byte[65536];
            while (true)
            {
                var r = await source.ReceiveAsync(bytes.AsMemory(), stop.Token);
                if (r.MessageType == WebSocketMessageType.Close)
                    return false;
                var fin = r.MessageType == WebSocketMessageType.Text && r.EndOfMessage && bytes.AsSpan(0, r.Count).SequenceEqual("FIN"u8);
                if (r.MessageType != WebSocketMessageType.Binary && !fin)
                    throw new InvalidDataException("Binary stream or FIN required.");
                await target.SendAsync(bytes.AsMemory(0, r.Count), r.MessageType, r.EndOfMessage, stop.Token);
                if (fin)
                    return true;
            }
        }
    }

    private static async Task FinishAsync(WebSocket socket)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            if (socket.State == WebSocketState.Open)
                await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "EOF", timeout.Token);
        }
        catch (Exception e) when (e is WebSocketException or OperationCanceledException) { socket.Abort(); }
    }
}
