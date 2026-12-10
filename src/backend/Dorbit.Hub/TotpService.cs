using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace Dorbit.Hub;

public sealed class TotpService(UserStore users, IDataProtectionProvider protection, TimeProvider clock)
{
    private sealed record Setup(string Secret, string Stamp, DateTimeOffset Expires);
    private readonly IDataProtector protector = protection.CreateProtector("Dorbit.Hub.TOTP.v1");
    private readonly Dictionary<string, Setup> pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly object gate = new();
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public (string Secret, string Uri) Begin(HubUser user, string password)
    {
        if (users.Authenticate(user.Name, password) is null)
            throw new ArgumentException("Current password is incorrect.");
        if (user.TotpSecret is not null)
            throw new ArgumentException("MFA is already enabled.");
        var secret = Encode(RandomNumberGenerator.GetBytes(20));
        lock (gate)
        {
            foreach (var name in pending.Where(p => p.Value.Expires <= clock.GetUtcNow()).Select(p => p.Key).ToArray())
                pending.Remove(name);
            pending[user.Name] = new(secret, user.Stamp, clock.GetUtcNow().AddMinutes(5));
        }
        return (secret, $"otpauth://totp/Dorbit.Hub:{Uri.EscapeDataString(user.Name)}?secret={secret}&issuer=Dorbit.Hub&algorithm=SHA1&digits=6&period=30");
    }

    public string[] Enable(string name, string? code)
    {
        lock (gate)
        {
            if (!pending.TryGetValue(name, out var setup) || setup.Expires <= clock.GetUtcNow() || users.Find(name)?.Stamp != setup.Stamp ||
                Match(setup.Secret, code, -1) is not { } step)
                throw new ArgumentException("Invalid or expired MFA setup.");
            var recovery = Enumerable.Range(0, 10).Select(_ => Convert.ToHexString(RandomNumberGenerator.GetBytes(8))).ToArray();
            users.Update(name, u => u with
            {
                TotpSecret = protector.Protect(setup.Secret),
                LastTotpStep = step,
                RecoveryCodes = recovery.Select(HashRecovery).ToArray(),
                Stamp = Guid.NewGuid().ToString("N")
            });
            pending.Remove(name);
            return recovery;
        }
    }

    public bool Verify(string name, string? code)
    {
        if (string.IsNullOrEmpty(code) || code.Length > 32)
            return false;
        lock (gate)
        {
            var user = users.Find(name);
            if (user?.TotpSecret is null)
                return false;
            if (code.Length == 16)
            {
                var hash = HashRecovery(code.ToUpperInvariant());
                if (!user.RecoveryCodes.Contains(hash, StringComparer.Ordinal))
                    return false;
                users.Update(name, u => u with { RecoveryCodes = u.RecoveryCodes.Where(h => h != hash).ToArray() });
                return true;
            }
            try
            {
                if (Match(protector.Unprotect(user.TotpSecret), code, user.LastTotpStep) is not { } step)
                    return false;
                users.Update(name, u => u with { LastTotpStep = step });
                return true;
            }
            catch (CryptographicException) { return false; }
        }
    }

    public void Disable(string name, string password, string? code)
    {
        if (users.Authenticate(name, password) is null || !Verify(name, code))
            throw new ArgumentException("Current password and an unused MFA/recovery code are required.");
        users.Update(name, u => u with { TotpSecret = null, RecoveryCodes = [], LastTotpStep = -1, Stamp = Guid.NewGuid().ToString("N") });
    }

    private long? Match(string secret, string? code, long last)
    {
        if (code is null || code.Length != 6 || code.Any(c => c is < '0' or > '9'))
            return null;
        var current = clock.GetUtcNow().ToUnixTimeSeconds() / 30;
        for (var step = current - 1; step <= current + 1; step++)
            if (step > last && HubServer.FixedEquals(Code(secret, step), code))
                return step;
        return null;
    }

    public static string Code(string secret, long step)
    {
        var key = new List<byte>();
        var value = 0;
        var bits = 0;
        foreach (var character in secret)
        {
            var digit = Alphabet.IndexOf(character);
            if (digit < 0)
                throw new ArgumentException("Invalid Base32 secret.");
            value = (value << 5) | digit;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                key.Add((byte)(value >> bits));
            }
        }
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        var hash = HMACSHA1.HashData(key.ToArray(), counter);
        var offset = hash[^1] & 15;
        var number = BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & 0x7fffffff;
        return (number % 1000000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static string Encode(byte[] bytes)
    {
        var result = new StringBuilder();
        var value = 0;
        var bits = 0;
        foreach (var item in bytes)
        {
            value = (value << 8) | item;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                result.Append(Alphabet[(value >> bits) & 31]);
            }
        }
        if (bits > 0)
            result.Append(Alphabet[(value << (5 - bits)) & 31]);
        return result.ToString();
    }
    private static string HashRecovery(string code) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));
}
