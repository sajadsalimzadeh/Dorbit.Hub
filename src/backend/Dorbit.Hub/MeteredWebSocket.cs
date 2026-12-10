using System.Net.WebSockets;

namespace Dorbit.Hub;

// Measure only the provider data socket, once for HTTP, WebSocket and raw TCP alike.
internal sealed class MeteredWebSocket(WebSocket inner, UsageStore usage, TunnelSession session) : WebSocket
{
    public override WebSocketCloseStatus? CloseStatus => inner.CloseStatus;
    public override string? CloseStatusDescription => inner.CloseStatusDescription;
    public override WebSocketState State => inner.State;
    public override string? SubProtocol => inner.SubProtocol;
    public override void Abort() => inner.Abort();
    public override void Dispose() => inner.Dispose();
    public override Task CloseAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) => inner.CloseAsync(closeStatus, statusDescription, cancellationToken);
    public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) => inner.CloseOutputAsync(closeStatus, statusDescription, cancellationToken);
    public override async Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken)
    {
        var result = await inner.ReceiveAsync(buffer, cancellationToken);
        if (result.MessageType == WebSocketMessageType.Binary)
            usage.Record(session, upload: result.Count);
        return result;
    }
    public override async ValueTask<ValueWebSocketReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var result = await inner.ReceiveAsync(buffer, cancellationToken);
        if (result.MessageType == WebSocketMessageType.Binary)
            usage.Record(session, upload: result.Count);
        return result;
    }
    public override async Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken)
    {
        await inner.SendAsync(buffer, messageType, endOfMessage, cancellationToken);
        if (messageType == WebSocketMessageType.Binary)
            usage.Record(session, download: buffer.Count);
    }
    public override async ValueTask SendAsync(ReadOnlyMemory<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken = default)
    {
        await inner.SendAsync(buffer, messageType, endOfMessage, cancellationToken);
        if (messageType == WebSocketMessageType.Binary)
            usage.Record(session, download: buffer.Length);
    }
}
