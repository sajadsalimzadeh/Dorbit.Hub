using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Dorbit.Hub;

public sealed record HubUser(string Name, string Hash, int MaxTunnels, bool Admin = false, bool MustChangePassword = false, bool Enabled = true, string Stamp = "");
public sealed class UserStore
{
    private readonly string path;
    private readonly object gate = new();
    private List<HubUser> users;
    public UserStore(string path)
    {
        this.path = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(this.path)!);
        users = File.Exists(this.path) ? JsonSerializer.Deserialize<List<HubUser>>(File.ReadAllText(this.path)) ?? throw new InvalidDataException("Invalid users file.")
            : [new("admin", Hash("admin"), 0, true, true, Stamp: Guid.NewGuid().ToString("N"))];
        if (!File.Exists(this.path)) Save(users);
    }
    public HubUser[] All() { lock (gate) return users.ToArray(); }
    public HubUser? Find(string name) { lock (gate) return users.FirstOrDefault(u => u.Name.Equals(name, StringComparison.OrdinalIgnoreCase)); }
    public HubUser? Authenticate(string name, string password)
    {
        if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(password) || name.Length > 64 || password.Length > 256) return null;
        var user = Find(name);
        // Perform the same expensive operation for unknown users as for existing users.
        return Verify(password, user?.Hash ?? dummyHash) && user is { Enabled: true } ? user : null;
    }
    private static readonly string dummyHash = Hash(Guid.NewGuid().ToString());
    public void Upsert(string name, string? password, int limit, bool enabled)
    {
        if (!Regex.IsMatch(name, "^[a-zA-Z0-9_.-]{1,64}$") || limit is < 0 or > 10000)
            throw new ArgumentException("Username: 1–64 letters, digits, dot, underscore or dash. Limit: 0–10000.");
        lock (gate)
        {
            var old = Find(name);
            if (old?.Admin == true && (!string.IsNullOrEmpty(password) || !enabled))
                throw new ArgumentException("Administrator quota can be edited here; use password change for its password. Administrator cannot be disabled.");
            if (old is null && string.IsNullOrEmpty(password)) throw new ArgumentException("Password required.");
            if (!string.IsNullOrEmpty(password)) ValidatePassword(password);
            var replacement = new HubUser(old?.Name ?? name, string.IsNullOrEmpty(password) ? old!.Hash : Hash(password), limit,
                Admin: old?.Admin ?? false, MustChangePassword: old?.MustChangePassword ?? false,
                Enabled: enabled, Stamp: old?.Admin == true ? old.Stamp : Guid.NewGuid().ToString("N"));
            var next = users.Where(u => !u.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Append(replacement).ToList();
            Save(next); users = next;
        }
    }
    public string CreateWithGeneratedPassword(string name, int limit, bool enabled)
    {
        lock (gate)
        {
            if (Find(name) is not null) throw new InvalidOperationException("This username already exists.");
            var password = GeneratePassword();
            Upsert(name, password, limit, enabled);
            return password;
        }
    }
    public string? ResetPassword(string name)
    {
        lock (gate)
        {
            var user = Find(name);
            if (user is null) return null;
            if (user.Admin) throw new ArgumentException("Use Change password to change the administrator password.");
            var password = GeneratePassword();
            var replacement = user with { Hash = Hash(password), Stamp = Guid.NewGuid().ToString("N") };
            var next = users.Select(u => u == user ? replacement : u).ToList();
            Save(next); users = next;
            return password;
        }
    }
    private static string GeneratePassword()
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        var characters = new char[20];
        do
        {
            for (var i = 0; i < characters.Length; i++) characters[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        } while (!characters.Any(char.IsLower) || !characters.Any(char.IsUpper) || !characters.Any(char.IsDigit));
        return new string(characters);
    }
    public bool Delete(string name)
    {
        lock (gate)
        {
            var user = Find(name);
            if (user is null) return false;
            if (user.Admin) throw new ArgumentException("Administrator accounts cannot be deleted.");
            var next = users.Where(u => u != user).ToList();
            Save(next); users = next;
            return true;
        }
    }
    public void ChangePassword(string name, string oldPassword, string newPassword)
    {
        ValidatePassword(newPassword);
        if (newPassword == oldPassword) throw new ArgumentException("Choose a different password.");
        lock (gate)
        {
            var old = Authenticate(name, oldPassword) ?? throw new ArgumentException("Current password is incorrect.");
            var next = users.Select(u => u == old ? u with { Hash = Hash(newPassword), MustChangePassword = false, Stamp = Guid.NewGuid().ToString("N") } : u).ToList();
            Save(next); users = next;
        }
    }
    private void Save(List<HubUser> values)
    {
        var temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(values, new JsonSerializerOptions { WriteIndented = true }));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(temp, path, true);
    }
    private static void ValidatePassword(string password)
    { if (password.Length is < 10 or > 256) throw new ArgumentException("Password must contain 10–256 characters."); }
    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210000, HashAlgorithmName.SHA256, 32);
        return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
    }
    public static bool Verify(string password, string encoded)
    {
        if (password.Length > 256) return false;
        var parts = encoded.Split(':');
        return CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(parts[1]),
            Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(parts[0]), 210000, HashAlgorithmName.SHA256, 32));
    }
}
