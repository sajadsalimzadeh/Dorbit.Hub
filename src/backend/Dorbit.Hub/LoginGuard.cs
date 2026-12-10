using Microsoft.Extensions.Logging.Abstractions;

namespace Dorbit.Hub;

public sealed record LoginBan(string Ip, string? User, DateTimeOffset Until);

public sealed class LoginGuard(TimeProvider clock, SecurityOptions? settings = null, ILogger<LoginGuard>? log = null)
{
    private sealed class Failures
    {
        public Queue<DateTimeOffset> Times { get; } = new();
        public DateTimeOffset Until;
    }
    private readonly SecurityOptions options = settings ?? new();
    private readonly ILogger<LoginGuard> logger = log ?? NullLogger<LoginGuard>.Instance;
    private readonly Dictionary<string, Failures> pairs = new();
    private readonly Dictionary<string, Failures> ips = new();
    private readonly object gate = new();

    public LoginBan[] Bans()
    {
        lock (gate)
        {
            Prune();
            return ips.Where(p => p.Value.Until > clock.GetUtcNow()).Select(p => new LoginBan(p.Key, null, p.Value.Until))
                .Concat(pairs.Where(p => p.Value.Until > clock.GetUtcNow()).Select(p =>
                {
                    var parts = p.Key.Split('\n');
                    return new LoginBan(parts[1], parts[0], p.Value.Until);
                })).ToArray();
        }
    }
    public void Unban(string ip)
    {
        lock (gate)
        {
            ips.Remove(ip);
            foreach (var key in pairs.Keys.Where(k => k.EndsWith("\n" + ip, StringComparison.Ordinal)).ToArray())
                pairs.Remove(key);
            logger.LogInformation("Login ban released for IP {Ip}", ip);
        }
    }
    public AuthenticationResult Attempt(string username, string ip, Func<AuthenticationResult> authenticate)
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            Prune();
            var key = username.ToUpperInvariant() + "\n" + ip;
            pairs.TryGetValue(key, out var pair);
            ips.TryGetValue(ip, out var address);
            var until = new[] { pair?.Until ?? default, address?.Until ?? default }.Max();
            if (until > now)
                return new(null, null, null, (int)Math.Ceiling((until - now).TotalSeconds));
            var result = authenticate();
            if (result.User is not null)
            {
                pairs.Remove(key);
                logger.LogInformation("Authentication succeeded for {User} from {Ip}", username, ip);
                return result;
            }
            Add(pairs, key, now);
            Add(ips, ip, now);
            until = new[] { pairs[key].Until, ips[ip].Until }.Max();
            logger.LogWarning("Authentication failed for {User} from {Ip}; locked: {Locked}", username, ip, until > now);
            return result with
            {
                RetryAfter = until > now ? (int)Math.Ceiling((until - now).TotalSeconds) : 0
            };
        }
    }
    private void Add(Dictionary<string, Failures> items, string key, DateTimeOffset now)
    {
        if (!items.TryGetValue(key, out var value))
            items[key] = value = new();
        value.Times.Enqueue(now);
        if (value.Times.Count >= options.LoginAttempts)
        {
            value.Until = now.AddMinutes(options.LockoutMinutes);
            value.Times.Clear();
        }
    }
    private void Prune()
    {
        var now = clock.GetUtcNow();
        foreach (var items in new[] { pairs, ips })
            foreach (var (key, value) in items.ToArray())
            {
                while (value.Times.TryPeek(out var time) && time <= now.AddMinutes(-options.LockoutMinutes))
                    value.Times.Dequeue();
                if (value.Until <= now && value.Times.Count == 0)
                    items.Remove(key);
            }
    }
}
