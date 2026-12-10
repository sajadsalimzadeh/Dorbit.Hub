using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Dorbit.Hub;

public sealed class OtpService(UserStore users, INotificationService notifications, TotpService totp,
    TimeProvider clock, SecurityOptions options, ILogger<OtpService> logger)
{
    private sealed record Challenge(string User, string Stamp, string Purpose, string Channel, string Target,
        byte[] Hash, DateTimeOffset Expires, int Attempts);
    private readonly Dictionary<string, Challenge> challenges = new();
    private readonly Dictionary<string, DateTimeOffset> cooldowns = new();
    private readonly object gate = new();
    private readonly byte[] hashKey = RandomNumberGenerator.GetBytes(32);

    public static string Contact(string channel, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        value = value.Trim();
        if (channel == "email" && value.Length <= 254 && MailAddress.TryCreate(value, out var address) &&
            address.Address == value && !value.Contains('\r') && !value.Contains('\n'))
            return value.ToLowerInvariant();
        if (channel == "mobile")
        {
            if (value.StartsWith("09", StringComparison.Ordinal))
                value = "+98" + value[1..];
            if (Regex.IsMatch(value, "^\\+[1-9][0-9]{7,14}$"))
                return value;
        }
        throw new ArgumentException("Enter a valid email address or an international mobile number.");
    }

    public async Task<string> RequestContactAsync(HubUser user, string channel, string target, CancellationToken ct) =>
        await SendAsync(user, "contact", channel, Contact(channel, target), ct);

    public async Task<string> RequestRecoveryAsync(string name, string channel, CancellationToken ct)
    {
        var user = name is { Length: <= 64 } ? users.Find(name) : null;
        var target = channel == "email" ? user?.Email : channel == "mobile" ? user?.Mobile : null;
        if (user is not { Enabled: true } || target is null)
            return Guid.NewGuid().ToString("N");
        try
        {
            return await SendAsync(user, "recovery", channel, target, ct);
        }
        catch (Exception exception) when (exception is NotificationException or ArgumentException)
        {
            logger.LogWarning("Password recovery delivery unavailable for {User}", user.Name);
            return Guid.NewGuid().ToString("N");
        }
    }

    private async Task<string> SendAsync(HubUser user, string purpose, string channel, string target, CancellationToken ct)
    {
        var id = Guid.NewGuid().ToString("N");
        var code = RandomNumberGenerator.GetInt32(1000000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
        lock (gate)
        {
            var now = clock.GetUtcNow();
            foreach (var key in challenges.Where(p => p.Value.Expires <= now).Select(p => p.Key).ToArray())
                challenges.Remove(key);
            foreach (var key in cooldowns.Where(p => p.Value <= now).Select(p => p.Key).ToArray())
                cooldowns.Remove(key);
            var userKey = user.Name.ToUpperInvariant() + ":" + purpose + ":" + channel;
            var targetKey = channel + ":" + target;
            if (cooldowns.ContainsKey(userKey) || cooldowns.ContainsKey(targetKey))
                throw new ArgumentException("Wait before requesting another code.");
            cooldowns[userKey] = cooldowns[targetKey] = now.AddSeconds(options.OtpResendSeconds);
            foreach (var key in challenges.Where(p => p.Value.User == user.Name && p.Value.Purpose == purpose && p.Value.Channel == channel).Select(p => p.Key).ToArray())
                challenges.Remove(key);
            challenges[id] = new(user.Name, user.Stamp, purpose, channel, target, Hash(id, code), now.AddMinutes(options.OtpLifetimeMinutes), 0);
        }
        try
        {
            if (channel == "mobile")
                await notifications.SendSmsAsync(target, "otp", [code], ct);
            else
                await notifications.SendEmailAsync(target, "Dorbit Hub verification code",
                $"Your verification code is {code}. It expires in {options.OtpLifetimeMinutes} minutes.", null, ct);
            logger.LogInformation("OTP sent for {Purpose}, user {User}, channel {Channel}", purpose, user.Name, channel);
            return id;
        }
        catch
        {
            lock (gate)
                challenges.Remove(id);
            throw;
        }
    }

    public void ConfirmContact(string name, string id, string code)
    {
        ArgumentNullException.ThrowIfNull(id);
        lock (gate)
        {
            var challenge = Verify(name, "contact", id, code);
            users.Update(name, u => challenge.Channel == "email" ? u with { Email = challenge.Target } : u with { Mobile = challenge.Target });
            challenges.Remove(id);
            logger.LogInformation("Recovery contact verified for {User}, channel {Channel}", name, challenge.Channel);
        }
    }

    public void Recover(string id, string code, string password, string? mfaCode)
    {
        ArgumentNullException.ThrowIfNull(id);
        UserStore.ValidatePassword(password);
        lock (gate)
        {
            if (!challenges.TryGetValue(id, out var candidate))
                throw new ArgumentException("Invalid or expired code.");
            var challenge = Verify(candidate.User, "recovery", id, code);
            var user = users.Find(challenge.User)!;
            if ((challenge.Channel == "email" ? user.Email : user.Mobile) != challenge.Target ||
                (user.TotpSecret is not null && !totp.Verify(user.Name, mfaCode)))
                throw new ArgumentException("Invalid verification or MFA code.");
            users.RecoverPassword(challenge.User, password);
            challenges.Remove(id);
            logger.LogInformation("Password recovered for {User}; previous sessions invalidated", user.Name);
        }
    }

    private Challenge Verify(string name, string purpose, string id, string code)
    {
        if (!challenges.TryGetValue(id, out var challenge) || challenge.User != name || challenge.Purpose != purpose ||
            challenge.Expires <= clock.GetUtcNow() || users.Find(name) is not { Enabled: true } user || user.Stamp != challenge.Stamp ||
            challenge.Attempts >= options.OtpAttempts)
            throw new ArgumentException("Invalid or expired code.");
        challenges[id] = challenge with
        {
            Attempts = challenge.Attempts + 1
        };
        if (code is not { Length: 6 } || !CryptographicOperations.FixedTimeEquals(challenge.Hash, Hash(id, code)))
        {
            logger.LogWarning("OTP verification failed for {User}, purpose {Purpose}", name, purpose);
            throw new ArgumentException("Invalid or expired code.");
        }
        return challenge;
    }
    private byte[] Hash(string id, string code) => HMACSHA256.HashData(hashKey, Encoding.UTF8.GetBytes(id + ":" + code));
}
