using System.Collections.Concurrent;
using System.Net.WebSockets;
using Dorbit.Hub.Transport;

namespace Dorbit.Hub;

public sealed class TunnelSession(string id, HubUser user, WebSocket control, string publicIp = "", int port = 0, string? tokenId = null) : IDisposable
{
    public string PublicIp { get; } = publicIp;
    public int Port { get; } = port;
    public string? TokenId { get; } = tokenId;
    internal UsageMeter? Usage;
    public string Id { get; } = id;
    public HubUser User { get; } = user;
    public WebSocket Control { get; } = control;
    public CancellationTokenSource Stop { get; } = new();
    public SemaphoreSlim SendLock { get; } = new(1);
    public ConcurrentDictionary<string, PendingStream> Streams { get; } = new();
    public async Task SendAsync(ControlMessage message, CancellationToken ct)
    {
        await SendLock.WaitAsync(ct);
        try
        {
            await Wire.SendAsync(Control, message, ct);
        }
        finally { SendLock.Release(); }
    }
    public void Dispose()
    {
        Stop.Cancel();
        Control.Abort();
        foreach (var stream in Streams.Values)
        {
            stream.Ready.TrySetCanceled();
            stream.Done.TrySetResult();
        }
    }
}
public sealed class PendingStream(TunnelSession owner)
{
    public TunnelSession Owner { get; } = owner;
    public string Id { get; } = Guid.NewGuid().ToString("N");
    public string Token { get; } = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    public TaskCompletionSource<(WebSocket? Socket, int Status)> Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Done { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public int Claimed;
}
public sealed class TunnelRegistry(ILogger<TunnelRegistry>? logger = null)
{
    private readonly object gate = new();
    public ConcurrentDictionary<string, TunnelSession> Tunnels { get; } = new();
    public ConcurrentDictionary<string, PendingStream> Pending { get; } = new();
    public bool CanRegister(string id, HubUser user)
    {
        return RegistrationError(id, user) is null;
    }
    public string? RegistrationError(string id, HubUser user)
    {
        lock (gate)
            return Tunnels.ContainsKey(id) ? "tunnel_exists"
            : Tunnels.Values.Count(t => t.User.Name == user.Name) >= user.MaxTunnels ? "tunnel_limit" : null;
    }
    public bool Register(TunnelSession session, Func<bool>? stillAuthorized = null)
    {
        lock (gate)
        {
            if (stillAuthorized?.Invoke() == false || !CanRegister(session.Id, session.User))
                return false;
            var registered = Tunnels.TryAdd(session.Id, session);
            if (registered)
                logger?.LogInformation("Tunnel {Tunnel} registered for {User} from {Ip}, destination port {Port}", session.Id, session.User.Name, session.PublicIp, session.Port);
            return registered;
        }
    }
    public void Remove(TunnelSession session)
    {
        lock (gate)
            if (Tunnels.TryRemove(new KeyValuePair<string, TunnelSession>(session.Id, session)))
                logger?.LogInformation("Tunnel {Tunnel} disconnected for {User}", session.Id, session.User.Name);
        session.Dispose();
    }
    public void Revoke(string name)
    {
        foreach (var s in Tunnels.Values.Where(s => s.User.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            Remove(s);
    }
    public void RevokeToken(string id)
    {
        foreach (var s in Tunnels.Values.Where(s => s.TokenId == id))
            Remove(s);
    }
}
