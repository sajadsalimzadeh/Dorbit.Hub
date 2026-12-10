using System.Text.RegularExpressions;

namespace Dorbit.Hub;

public sealed record HubRole(string Name, string[] Permissions);

public sealed class RoleStore
{
    public static readonly string[] Permissions = ["users.manage", "roles.manage", "tunnels.view", "tunnels.manage", "statistics.view"];
    private readonly object gate = new();
    private readonly string path;
    private List<HubRole> roles;
    public RoleStore(string directory)
    {
        path = Path.Combine(directory, "roles.json");
        roles = JsonFile.Read<List<HubRole>>(path, () =>
            [new("admin", Permissions), new("operator", ["tunnels.view", "tunnels.manage", "statistics.view"]), new("user", [])]);
        if (!File.Exists(path))
            Save(roles);
    }
    public HubRole[] All()
    {
        lock (gate)
            return roles.ToArray();
    }
    public string[] Effective(HubUser user, DateTimeOffset? at = null)
    {
        if (user.Admin)
            return Permissions;
        var now = at ?? DateTimeOffset.UtcNow;
        lock (gate)
            return roles.Where(r => user.Roles.Contains(r.Name, StringComparer.OrdinalIgnoreCase)
                && !user.RoleAccess.Any(g => g.Service.Equals(r.Name, StringComparison.OrdinalIgnoreCase) && g.Expires <= now))
            .SelectMany(r => r.Permissions)
            .Concat(user.ServiceAccess.Where(g => g.Expires is null || g.Expires > now).Select(g => g.Service))
            .Where(p => Permissions.Contains(p) && !user.ServiceAccess.Any(g => g.Service == p && g.Expires <= now))
            .Distinct().ToArray();
    }
    public string[] Validate(string[]? names)
    {
        lock (gate)
        {
            if (names is null || names.Length > 32 || names.Any(n => !roles.Any(r => r.Name.Equals(n, StringComparison.OrdinalIgnoreCase))))
                throw new ArgumentException("Unknown role or too many roles.");
            return names.Select(n => roles.Single(r => r.Name.Equals(n, StringComparison.OrdinalIgnoreCase)).Name).Distinct().ToArray();
        }
    }
    public void Upsert(string name, string[]? permissions)
    {
        if (!Regex.IsMatch(name, "^[a-zA-Z0-9_.-]{1,64}$") || permissions is null || permissions.Any(p => !Permissions.Contains(p)))
            throw new ArgumentException("Invalid role name or permission.");
        if (name.Equals("admin", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The built-in admin role cannot be changed.");
        lock (gate)
        {
            var next = roles.Where(r => !r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Append(new HubRole(name, permissions.Distinct().ToArray())).ToList();
            Save(next);
            roles = next;
        }
    }
    public bool Delete(string name, UserStore users)
    {
        lock (gate)
        {
            if (name.Equals("admin", StringComparison.OrdinalIgnoreCase) || name.Equals("user", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Built-in admin and user roles cannot be deleted.");
            if (users.All().Any(u => u.Roles.Contains(name, StringComparer.OrdinalIgnoreCase)))
                throw new ArgumentException("Remove this role from users before deleting it.");
            var next = roles.Where(r => !r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
            if (next.Count == roles.Count)
                return false;
            Save(next);
            roles = next;
            return true;
        }
    }
    private void Save(List<HubRole> next) => JsonFile.Write(path, next);
}
