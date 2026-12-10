using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;

namespace Dorbit.Hub;

public sealed record AccessSession(string Id, string User, string Stamp, string Csrf, DateTimeOffset Created,
    DateTimeOffset? Expires, string Ip, string Label, DateTimeOffset LastActivity);
public sealed record AuthenticationResult(HubUser? User, AccessSession? Session, string? Token, int RetryAfter = 0);

public sealed class AuthenticationService
{
    private const string Issuer = "Dorbit.Hub";
    private readonly UserStore users;
    private readonly LoginGuard guard;
    private readonly TimeProvider clock;
    private readonly string path;
    private readonly SymmetricSecurityKey key;
    private readonly object gate = new();
    private readonly Dictionary<string, AccessSession> sessions;
    private readonly TotpService? totp;
    private readonly ILogger<AuthenticationService> logger;
    private bool dirty;

    public AuthenticationService(string directory, UserStore users, LoginGuard guard, TimeProvider clock,
        SecurityOptions? options = null, TotpService? totp = null, ILogger<AuthenticationService>? logger = null)
    {
        this.users = users;
        this.guard = guard;
        this.clock = clock;
        this.totp = totp;
        this.logger = logger ?? NullLogger<AuthenticationService>.Instance;
        var settings = options ?? new();
        settings.Validate();
        path = Path.Combine(directory, "tokens.json");
        key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(settings.JwtSecret));
        sessions = JsonFile.Read(path, () => new Dictionary<string, AccessSession>());
    }

    public static string Ip(HttpContext context)
    {
        var ip = context.Connection.RemoteIpAddress ?? IPAddress.None;
        return (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
    }

    public AuthenticationResult Login(string? username, string? credential, string ip, string? code = null)
    {
        if (username is null || credential is null || username.Length is 0 or > 64 || credential.Length is 0 or > 8192 ||
            username.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-')))
            return guard.Attempt("<invalid>", ip, () => new(null, null, null));
        return guard.Attempt(username, ip, () =>
        {
            var tokenSession = Validate(credential, ip);
            if (tokenSession is not null && tokenSession.User.Equals(username, StringComparison.OrdinalIgnoreCase))
                return new(users.Find(tokenSession.User), tokenSession, credential);
            var user = credential.Length <= 256 ? users.Authenticate(username, credential) : null;
            if (user is null || !IpRules.Allows(user.Security.AllowedIps, ip) ||
                (user.TotpSecret is not null && (totp is null || !totp.Verify(user.Name, code))))
                return new(null, null, null);
            return new(users.Find(user.Name), null, null);
        });
    }

    public (string Token, AccessSession Session) Issue(HubUser user, string ip, string label = "Dashboard", int? lifetimeMinutes = null, bool unlimited = false)
    {
        lock (gate)
        {
            if (users.Find(user.Name) is not { Enabled: true } current || current.Stamp != user.Stamp || !IpRules.Allows(current.Security.AllowedIps, ip))
                throw new ArgumentException("User is disabled, changed or disallowed from this IP.");
            var policy = current.Security;
            var now = clock.GetUtcNow();
            foreach (var id in sessions.Where(s => !IsActiveUnsafe(s.Value)).Select(s => s.Key).ToArray())
                sessions.Remove(id);
            if (sessions.Values.Count(s => s.User.Equals(user.Name, StringComparison.OrdinalIgnoreCase)) >= policy.MaximumActiveTokens)
                throw new ArgumentException($"Revoke an active token before creating another (limit: {policy.MaximumActiveTokens}).");
            if (lifetimeMinutes is <= 0 || (unlimited && policy.TokenLifetimeMinutes is not null) ||
                (lifetimeMinutes is { } requested && policy.TokenLifetimeMinutes is { } maximum && requested > maximum))
                throw new ArgumentException("Requested token lifetime exceeds the user's policy.");
            var minutes = unlimited ? null : lifetimeMinutes ?? policy.TokenLifetimeMinutes;
            var session = new AccessSession(Guid.NewGuid().ToString("N"), user.Name, user.Stamp,
                Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), now,
                minutes is { } duration ? now.AddMinutes(duration) : null, ip, label[..Math.Min(label.Length, 80)], now);
            var payload = new JwtPayload(Issuer, Issuer,
                [new Claim(JwtRegisteredClaimNames.Sub, user.Name), new Claim(JwtRegisteredClaimNames.Jti, session.Id)],
                now.UtcDateTime, session.Expires?.UtcDateTime, now.UtcDateTime);
            var jwt = new JwtSecurityToken(new JwtHeader(new SigningCredentials(key, SecurityAlgorithms.HmacSha256)), payload);
            sessions.Add(session.Id, session);
            Save();
            logger.LogInformation("Token {Session} issued for {User} from {Ip}, expiry {Expiry}", session.Id, user.Name, ip, session.Expires);
            return (new JwtSecurityTokenHandler().WriteToken(jwt), session);
        }
    }

    public AccessSession? Validate(string? token, string? ip = null, bool touch = true)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 8192)
            return null;
        try
        {
            var principal = new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateToken(token, new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = key,
                ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
                ValidateIssuer = true,
                ValidIssuer = Issuer,
                ValidateAudience = true,
                ValidAudience = Issuer,
                ValidateLifetime = true,
                RequireExpirationTime = false,
                RequireSignedTokens = true,
                ClockSkew = TimeSpan.Zero,
                LifetimeValidator = (nbf, exp, _, _) => (exp is null || exp > clock.GetUtcNow().UtcDateTime)
                    && (nbf is null || nbf <= clock.GetUtcNow().UtcDateTime)
            }, out _);
            var id = principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;
            lock (gate)
            {
                if (id is null || !sessions.TryGetValue(id, out var session) || !IsActiveUnsafe(session) ||
                    principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value != session.User ||
                    (ip is not null && !IpRules.Allows(users.Find(session.User)!.Security.AllowedIps, ip)))
                    return null;
                if (touch)
                {
                    session = session with
                    {
                        LastActivity = clock.GetUtcNow()
                    };
                    sessions[id] = session;
                    dirty = true;
                }
                return session;
            }
        }
        catch (Exception exception) when (exception is SecurityTokenException or ArgumentException) { return null; }
    }

    public bool CanPublish(HubUser user) => users.Find(user.Name) is { Enabled: true } current && current.Stamp == user.Stamp
        && current.ServiceAccess.Any(g => g.Service == "tunnels.publish" && (g.Expires is null || g.Expires > clock.GetUtcNow()));
    public bool IsActive(string id)
    {
        lock (gate)
            return sessions.TryGetValue(id, out var session) && IsActiveUnsafe(session);
    }

    // Tunnel traffic counts as activity; keepalives and dashboard polling do not.
    public void Touch(string? id)
    {
        lock (gate)
            if (id is not null && sessions.TryGetValue(id, out var session) && IsActiveUnsafe(session))
            {
                sessions[id] = session with
                {
                    LastActivity = clock.GetUtcNow()
                };
                dirty = true;
            }
    }
    private bool IsActiveUnsafe(AccessSession session)
    {
        var now = clock.GetUtcNow();
        return (session.Expires is null || session.Expires > now) && users.Find(session.User) is { Enabled: true } user
            && user.Stamp == session.Stamp && (user.Security.IdleTimeoutMinutes is null || session.LastActivity.AddMinutes(user.Security.IdleTimeoutMinutes.Value) > now);
    }
    public AccessSession[] Active(string user)
    {
        lock (gate)
            return sessions.Values.Where(s => s.User.Equals(user, StringComparison.OrdinalIgnoreCase) && IsActiveUnsafe(s)).OrderByDescending(s => s.Created).ToArray();
    }
    public bool Revoke(string user, string id)
    {
        lock (gate)
        {
            if (!sessions.TryGetValue(id, out var session) || !session.User.Equals(user, StringComparison.OrdinalIgnoreCase))
                return false;
            sessions.Remove(id);
            Save();
            logger.LogInformation("Token {Session} revoked for {User}", id, user);
            return true;
        }
    }
    public void RevokeAll(string user)
    {
        lock (gate)
        {
            foreach (var id in sessions.Values.Where(s => s.User.Equals(user, StringComparison.OrdinalIgnoreCase)).Select(s => s.Id).ToArray())
                sessions.Remove(id);
            Save();
            logger.LogInformation("All sessions revoked for {User}", user);
        }
    }
    public AccessSession? Session(HttpContext context)
    {
        const string item = "Dorbit.Session";
        if (context.Items.TryGetValue(item, out var cached))
            return cached as AccessSession;
        var header = context.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..] : context.Request.Cookies["dorbit-admin"];
        var session = Validate(token, Ip(context), context.Request.Headers["X-Background"] != "true");
        context.Items[item] = session;
        return session;
    }
    public bool Authorized(HttpContext context, RoleStore roles, string? permission = null, bool allowPasswordChange = false)
    {
        var session = Session(context);
        if (session is null || users.Find(session.User) is not { } user || (!allowPasswordChange && user.MustChangePassword))
            return false;
        if (permission is not null && !roles.Effective(user, clock.GetUtcNow()).Contains(permission))
            return false;
        return HttpMethods.IsGet(context.Request.Method) || (SameOrigin(context) &&
            (context.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                || HubServer.FixedEquals(context.Request.Headers["X-CSRF"].ToString(), session.Csrf)));
    }
    public static bool SameOrigin(HttpContext context)
    {
        if (context.Request.Headers["Sec-Fetch-Site"] == "cross-site")
            return false;
        var origin = context.Request.Headers.Origin.ToString();
        if (origin.Length > 0 && context.RequestServices.GetService<SecurityOptions>() is { } security
            && security.AllowedPanelOrigins.Contains(origin, StringComparer.Ordinal))
            return true;
        return origin.Length == 0 || Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            && uri.Authority.Equals(context.Request.Host.Value, StringComparison.OrdinalIgnoreCase) && uri.Scheme == context.Request.Scheme;
    }
    public static void Cookie(HttpContext context, string token, AccessSession session) => context.Response.Cookies.Append("dorbit-admin", token,
        new CookieOptions
        {
            HttpOnly = true,
            Secure = context.Request.IsHttps,
            SameSite = SameSiteMode.Strict,
            Path = "/api",
            MaxAge = session.Expires is { } expires ? expires - DateTimeOffset.UtcNow : null
        });
    public void Persist()
    {
        lock (gate)
        if (dirty)
            Save();
    }
    private void Save()
    {
        JsonFile.Write(path, sessions);
        dirty = false;
    }
}
