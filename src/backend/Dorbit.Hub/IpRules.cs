using System.Net;
using System.Net.Sockets;

namespace Dorbit.Hub;

public static class IpRules
{
    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static (IPAddress Address, int Prefix) Parse(string rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var parts = rule.Split('/');
        if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out var parsed))
            throw new ArgumentException("Allowed IPs must be IP addresses or CIDR ranges.");
        var address = Normalize(parsed);
        var bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = bits;
        if (parts.Length == 2 && (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > bits))
            throw new ArgumentException("Invalid CIDR prefix.");
        return (address, prefix);
    }

    public static void Validate(string[] rules)
    {
        if (rules.Length > 100)
            throw new ArgumentException("At most 100 allowed IP rules are supported.");
        foreach (var rule in rules)
            _ = Parse(rule);
    }

    public static bool Allows(string[] rules, string ip)
    {
        if (rules.Length == 0)
            return true;
        if (!IPAddress.TryParse(ip, out var address))
            return false;
        var bytes = Normalize(address).GetAddressBytes();
        return rules.Any(rule =>
        {
            var (network, prefix) = Parse(rule);
            var expected = network.GetAddressBytes();
            if (expected.Length != bytes.Length)
                return false;
            for (var i = 0; i < bytes.Length && prefix > 0; i++, prefix -= 8)
            {
                var mask = (byte)(255 << (8 - Math.Min(8, prefix)));
                if ((bytes[i] & mask) != (expected[i] & mask))
                    return false;
            }
            return true;
        });
    }
}
