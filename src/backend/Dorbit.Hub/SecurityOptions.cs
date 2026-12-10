using System.Text;

namespace Dorbit.Hub;

public sealed class SecurityOptions
{
    public const string DefaultJwtSecret = "<THIS IS THE PLACE TO SET JWT SECRET KEY - REPLACE BEFORE PRODUCTION>";
    public string JwtSecret { get; set; } = DefaultJwtSecret;
    public string[] AllowedPanelOrigins { get; set; } = [];
    public int LoginAttempts { get; set; } = 10;
    public int LockoutMinutes { get; set; } = 30;
    public int MaximumActiveTokens { get; set; } = 5;
    public int? TokenLifetimeMinutes { get; set; } = 1440;
    public int? IdleTimeoutMinutes { get; set; } = 30;
    public int OtpLifetimeMinutes { get; set; } = 5;
    public int OtpAttempts { get; set; } = 5;
    public int OtpResendSeconds { get; set; } = 60;
    public int AntiDosRequests { get; set; } = 120;
    public int SensitiveRequests { get; set; } = 20;
    public int AntiDosWindowSeconds { get; set; } = 60;
    public int AntiDosBlockSeconds { get; set; } = 300;

    public void Validate()
    {
        if (AllowedPanelOrigins is null || AllowedPanelOrigins.Any(origin =>
            !Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https")
            || uri.UserInfo.Length > 0 || uri.AbsolutePath != "/" || uri.Query.Length > 0 || uri.Fragment.Length > 0
            || origin != uri.GetLeftPart(UriPartial.Authority)))
            throw new ArgumentException("Security:AllowedPanelOrigins must contain exact HTTP(S) origins without a trailing slash.");
        if (string.IsNullOrWhiteSpace(JwtSecret))
            JwtSecret = DefaultJwtSecret;
        if (Encoding.UTF8.GetByteCount(JwtSecret) < 32)
            throw new ArgumentException("Security:JwtSecret must contain at least 32 UTF-8 bytes.");
        if (LoginAttempts < 1 || LockoutMinutes < 1 || MaximumActiveTokens < 1 ||
            TokenLifetimeMinutes is <= 0 || IdleTimeoutMinutes is <= 0 || OtpLifetimeMinutes < 1 ||
            OtpAttempts < 1 || OtpResendSeconds < 1 || AntiDosRequests < 1 || SensitiveRequests < 1 ||
            AntiDosWindowSeconds < 1 || AntiDosBlockSeconds < 1)
            throw new ArgumentException("Security limits must be positive; use null for unlimited token or idle lifetime.");
    }
}

public sealed record UserSecurityPolicy
{
    public string[] AllowedIps { get; init; } = [];
    public int MaximumActiveTokens { get; init; } = 5;
    public int? TokenLifetimeMinutes { get; init; } = 1440;
    public int? IdleTimeoutMinutes { get; init; } = 30;
}

public sealed record AccessGrant(string Service, DateTimeOffset? Expires);
