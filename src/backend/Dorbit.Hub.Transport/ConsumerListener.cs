using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;

namespace Dorbit.Hub.Transport;

public sealed class ConsumerListener(Uri address, int port, IReadOnlyDictionary<string, string>? headers = null, bool rawTransport = true)
{
    public Action<string>? StatusChanged
    {
        get; set;
    }
    public int BoundPort
    {
        get; private set;
    }
    public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public event Action? StreamClosed;
    public async Task RunAsync(CancellationToken ct)
    {
        var listener = new TcpListener(IPAddress.Loopback, port);
        var tasks = new ConcurrentDictionary<long, Task>();
        long sequence = 0;
        try
        {
            listener.Start();
            BoundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            Started.TrySetResult();
            while (!ct.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(ct);
                var id = Interlocked.Increment(ref sequence);
                var task = Task.Run(() => Serve(client), CancellationToken.None);
                tasks[id] = task;
                _ = task.ContinueWith(_ => { tasks.TryRemove(id, out var ignored); }, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception e) { Started.TrySetException(e); throw; }
        finally { listener.Stop(); await Task.WhenAll(tasks.Values); }

        async Task Serve(TcpClient client)
        {
            using (client)
            using (var socket = new ClientWebSocket())
            {
                try
                {
                    client.NoDelay = true;
                    Wire.Configure(socket);
                    foreach (var header in headers ?? new Dictionary<string, string>())
                        socket.Options.SetRequestHeader(header.Key, header.Value);
                    if (rawTransport)
                        socket.Options.SetRequestHeader("X-Dorbit-Transport", "tcp-v1");
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromSeconds(25));
                    await socket.ConnectAsync(Wire.WebSocketUri(address, address.AbsolutePath), timeout.Token);
                    StatusChanged?.Invoke("Stream connected");
                    await Wire.BridgeAsync(socket, client.GetStream(), ct, () => client.Client.Shutdown(SocketShutdown.Send));
                }
                catch (Exception e) when (e is not OutOfMemoryException) { if (!ct.IsCancellationRequested) StatusChanged?.Invoke($"Stream closed: {e.Message}"); }
                finally { StreamClosed?.Invoke(); }
            }
        }
    }
}
