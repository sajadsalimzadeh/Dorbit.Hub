using System.Net.WebSockets;

namespace Dorbit.Hub.Transport;

// Adapts the existing provider's TCP-over-WebSocket stream to the HTTP forwarder's transport.
// Disposing it terminates only this request's TCP connection, never the provider control session.
public sealed class TunnelWebSocketStream(WebSocket socket, bool leaveOpen = false) : Stream
{
    private readonly byte[] receiveBuffer = new byte[65536];
    private int offset, available;
    private bool eof;
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException(); set => throw new NotSupportedException();
    }
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (buffer.IsEmpty)
            return 0;
        while (available == 0 && !eof)
        {
            var result = await socket.ReceiveAsync(receiveBuffer.AsMemory(), ct);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                eof = true;
                break;
            }
            if (result.MessageType == WebSocketMessageType.Text && result.EndOfMessage && receiveBuffer.AsSpan(0, result.Count).SequenceEqual("FIN"u8))
            {
                eof = true;
                break;
            }
            if (result.MessageType != WebSocketMessageType.Binary)
                throw new IOException("Invalid tunnel data frame.");
            offset = 0;
            available = result.Count;
        }
        var count = Math.Min(available, buffer.Length);
        receiveBuffer.AsMemory(offset, count).CopyTo(buffer);
        offset += count;
        available -= count;
        return count;
    }
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        while (!buffer.IsEmpty)
        {
            var count = Math.Min(buffer.Length, 65536);
            await socket.SendAsync(buffer[..count], WebSocketMessageType.Binary, true, ct);
            buffer = buffer[count..];
        }
    }
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => WriteAsync(buffer.AsMemory(offset, count), ct).AsTask();
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Flush()
    {
    }
    public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    protected override void Dispose(bool disposing)
    {
        if (disposing && !leaveOpen)
            socket.Abort();
        base.Dispose(disposing);
    }
}
