using System.Collections.Concurrent;
using System.Globalization;

namespace Dorbit.Hub;

public sealed record UsageRow(string User, string TunnelId, string PublicIp, int Port, string? Day,
    long UploadBytes, long DownloadBytes, long Connections, DateTimeOffset LastActivity);

public sealed class UsageCounter(string user, string id, string ip, int port, string? day)
{
    private long upload, download, connections, last;
    public void Add(long up, long down, long count, DateTimeOffset now)
    {
        Interlocked.Add(ref upload, up);
        Interlocked.Add(ref download, down);
        Interlocked.Add(ref connections, count);
        Interlocked.Exchange(ref last, now.UtcTicks);
    }
    public UsageRow Snapshot() => new(user, id, ip, port, day, Interlocked.Read(ref upload), Interlocked.Read(ref download),
        Interlocked.Read(ref connections), new DateTimeOffset(Interlocked.Read(ref last), TimeSpan.Zero));
}

internal sealed class UsageMeter(UsageStore store, TunnelSession session, TimeProvider clock)
{
    private sealed record Bucket(long Day, UsageCounter Counter);
    private readonly UsageCounter total = store.Get(session.User.Name, session.Id, session.PublicIp, session.Port, null);
    private Bucket? daily;
    public void Add(long upload, long download, long connections)
    {
        var now = clock.GetUtcNow();
        var day = now.UtcTicks / TimeSpan.TicksPerDay;
        var bucket = Volatile.Read(ref daily);
        if (bucket?.Day != day)
        {
            bucket = new(day, store.Get(session.User.Name, session.Id, session.PublicIp, session.Port, now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));
            Volatile.Write(ref daily, bucket);
        }
        total.Add(upload, download, connections, now);
        bucket.Counter.Add(upload, download, connections, now);
    }
}

public sealed class UsageStore
{
    private readonly ConcurrentDictionary<(string User, string Id, string? Day), UsageCounter> counters = new();
    private readonly string path;
    private readonly TimeProvider clock;
    private readonly AuthenticationService? auth;
    private readonly SemaphoreSlim saving = new(1);
    public UsageStore(string directory, TimeProvider clock, AuthenticationService? auth = null)
    {
        this.clock = clock;
        this.auth = auth;
        path = Path.Combine(directory, "usage.json");
        foreach (var row in JsonFile.Read<UsageRow[]>(path, () => []))
        {
            var counter = Get(row.User, row.TunnelId, row.PublicIp, row.Port, row.Day);
            counter.Add(row.UploadBytes, row.DownloadBytes, row.Connections, row.LastActivity);
        }
        Prune();
    }
    internal UsageCounter Get(string user, string id, string ip, int port, string? day) =>
        counters.GetOrAdd((user, id, day), _ => new(user, id, ip, port, day));
    public void Record(TunnelSession session, long upload = 0, long download = 0, long connections = 0)
    {
        if (upload > 0 || download > 0)
            auth?.Touch(session.TokenId);
        var meter = Volatile.Read(ref session.Usage);
        if (meter is null)
        {
            var created = new UsageMeter(this, session, clock);
            meter = Interlocked.CompareExchange(ref session.Usage, created, null) ?? created;
        }
        meter.Add(upload, download, connections);
    }
    public UsageRow[] Snapshot(string? user = null) => counters.Values.Select(c => c.Snapshot())
        .Where(r => user is null || r.User.Equals(user, StringComparison.OrdinalIgnoreCase)).OrderByDescending(r => r.LastActivity).ToArray();
    private void Prune()
    {
        var cutoff = clock.GetUtcNow().AddDays(-89).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        foreach (var key in counters.Keys)
            if (key.Day is not null && string.CompareOrdinal(key.Day, cutoff) < 0)
                counters.TryRemove(key, out _);
    }
    public async Task PersistAsync(CancellationToken ct = default)
    {
        await saving.WaitAsync(ct);
        try
        {
            Prune();
            await File.WriteAllTextAsync(path + ".tmp", JsonFile.Serialize(Snapshot()), ct);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(path + ".tmp", UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(path + ".tmp", path, true);
        }
        finally { saving.Release(); }
    }
}

public sealed class HubMaintenance(UsageStore usage, TunnelRegistry registry, AuthenticationService auth, ILogger<HubMaintenance> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        var ticks = 0;
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                foreach (var tunnel in registry.Tunnels.Values)
                    if (!auth.CanPublish(tunnel.User) || (tunnel.TokenId is { } id && !auth.IsActive(id)))
                        registry.Remove(tunnel);
                if (ticks % 15 == 0)
                    auth.Persist();
                if (++ticks % 60 == 0)
                    try
                    {
                        await usage.PersistAsync(stoppingToken);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { logger.LogError(e, "Could not persist usage; retrying next minute."); }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }
    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        auth.Persist();
        await usage.PersistAsync(cancellationToken);
    }
}
