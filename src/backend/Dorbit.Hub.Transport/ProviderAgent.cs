using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;

namespace Dorbit.Hub.Transport;

public sealed record Admission(int Status = 200, IDisposable? Lease = null);

public sealed class ProviderAgent(Uri server, string user, string password, int localPort)
{
    public Action<string>? StatusChanged
    {
        get; set;
    }
    public Func<IReadOnlyDictionary<string, string>, Admission>? Authorize
    {
        get; set;
    }
    public async Task RunAsync(CancellationToken ct)
    {
        var attempt = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RunSessionAsync(ct);
                attempt = 0;
            }
            catch (Exception e) when (!ct.IsCancellationRequested && e is not OutOfMemoryException)
            {
                StatusChanged?.Invoke($"Disconnected: {e.Message}");
            }
            if (ct.IsCancellationRequested)
                break;
            var delay = Math.Min(30, Math.Pow(2, Math.Min(attempt++, 5))) + Random.Shared.NextDouble();
            StatusChanged?.Invoke($"Reconnecting in {delay:F1}s");
            await Task.Delay(TimeSpan.FromSeconds(delay), ct);
        }
    }

    private async Task RunSessionAsync(CancellationToken ct)
    {
        using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var control = new ClientWebSocket();
        Wire.Configure(control);
        control.Options.CollectHttpResponseDetails = true;
        control.Options.SetRequestHeader("Authorization", new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}"))).ToString());
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            try
            {
                await control.ConnectAsync(Wire.WebSocketUri(server, $"/provider/{localPort}"), timeout.Token);
            }
            catch (WebSocketException) when (control.HttpStatusCode == System.Net.HttpStatusCode.Conflict)
            {
                var quota = control.HttpResponseHeaders?.TryGetValue("X-Dorbit-Error", out var reasons) == true && reasons.Contains("tunnel_limit");
                throw new IOException(quota
                    ? "Published tunnel limit reached. Increase this user's Maximum published tunnels in the Hub panel (admin starts with 0), or use another account."
                    : "This tunnel is already published. Stop the other client using the same public IP, local port and user, or choose another port.");
            }
            catch (WebSocketException) when (control.HttpStatusCode == System.Net.HttpStatusCode.TooManyRequests)
            {
                var retry = control.HttpResponseHeaders?.TryGetValue("Retry-After", out var values) == true ? values.FirstOrDefault() : null;
                StatusChanged?.Invoke($"Login temporarily locked. Retry after {retry ?? "180"} seconds.");
                await Task.Delay(TimeSpan.FromSeconds(int.TryParse(retry, out var seconds) ? Math.Clamp(seconds, 1, 1800) : 180), ct);
                throw new IOException("Authentication lock expired; retrying.");
            }
        }
        var hello = await Wire.ReceiveAsync(control, session.Token);
        if (hello is not { Type: "registered", Id: not null, Address: not null, BaseAddress: not null })
            throw new IOException("Invalid registration response.");
        StatusChanged?.Invoke(hello.Address);
        StatusChanged?.Invoke($"BASE_URL: {hello.BaseAddress}");
        using var sendLock = new SemaphoreSlim(1);
        var tasks = new ConcurrentDictionary<string, Task>();
        try
        {
            while (await Wire.ReceiveAsync(control, session.Token) is { } message)
            {
                if (message.Type != "connect" || message.Id is null || message.Token is null)
                    continue;
                // Queue first so completion cannot race dictionary insertion.
                var task = Task.Run(() => ForwardAsync(message), CancellationToken.None);
                tasks[message.Id] = task;
                _ = task.ContinueWith(_ => { tasks.TryRemove(message.Id, out var ignored); }, TaskScheduler.Default);
            }
        }
        finally
        {
            await session.CancelAsync();
            control.Abort();
            await Task.WhenAll(tasks.Values);
        }

        async Task ForwardAsync(ControlMessage request)
        {
            IDisposable? lease = null;
            var established = false;
            try
            {
                var admission = Authorize?.Invoke(request.Headers ?? []) ?? new Admission();
                lease = admission.Lease;
                if (admission.Status != 200)
                {
                    await Reject(admission.Status);
                    return;
                }
                using var tcp = new TcpClient { NoDelay = true };
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(session.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(15));
                await tcp.ConnectAsync("127.0.0.1", localPort, timeout.Token);
                using var socket = new ClientWebSocket();
                Wire.Configure(socket);
                socket.Options.SetRequestHeader("Authorization", $"Bearer {request.Token}");
                await socket.ConnectAsync(Wire.WebSocketUri(server, $"/relay/{request.Id}"), timeout.Token);
                established = true;
                await Wire.BridgeAsync(socket, tcp.GetStream(), session.Token, () => tcp.Client.Shutdown(SocketShutdown.Send));
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                if (!established && !session.IsCancellationRequested)
                    try
                    {
                        await Reject(502);
                    }
                    catch (Exception ex) when (ex is WebSocketException or OperationCanceledException) { }
            }
            finally { lease?.Dispose(); }
            async Task Reject(int status)
            {
                await sendLock.WaitAsync(session.Token);
                try
                {
                    await Wire.SendAsync(control, new("reject", request.Id, Status: status), session.Token);
                }
                finally { sendLock.Release(); }
            }
        }
    }
}
