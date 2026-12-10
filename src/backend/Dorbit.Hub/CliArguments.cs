public sealed record HubArguments(string Mode, Dictionary<string, string> Options)
{
    public static HubArguments Parse(string[] args)
    {
        string mode;
        int skip;
        if (args.Length >= 2 && args[0] == "server" && args[1] == "start")
        {
            mode = "server";
            skip = 2;
        }
        else if (args.Length >= 2 && args[0] == "client" && args[1] == "connect")
        {
            mode = "connect";
            skip = 2;
        }
        else if (args.Length >= 1 && args[0] == "client")
        {
            mode = "client";
            skip = 1;
        }
        else
            throw new ArgumentException("Unknown command. Use --help.");
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = skip; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException("Options must use --name value or a documented flag.");
            var name = args[i][2..];
            var value = name is "startup" or "remove-startup" ? "true"
                : ++i < args.Length && !args[i].StartsWith("--", StringComparison.Ordinal) ? args[i] : throw new ArgumentException($"Missing value for --{name}");
            if (!options.TryAdd(name, value))
            {
                if (mode == "server" && name is "public-url" or "trusted-proxy")
                    options[name] += ";" + value;
                else
                    throw new ArgumentException($"Duplicate option --{name}");
            }
        }
        string[] allowed = mode switch
        {
            "server" => ["urls", "data", "public-url", "trusted-proxy"],
            "connect" => ["address", "port"],
            _ => ["server", "user", "pass", "port", "startup", "remove-startup", "service-config"]
        };
        foreach (var key in options.Keys)
        if (!allowed.Contains(key))
            throw new ArgumentException($"Unknown option --{key}");
        if (options.ContainsKey("startup") && options.ContainsKey("remove-startup"))
            throw new ArgumentException("Choose either --startup or --remove-startup.");
        if (options.ContainsKey("service-config") && options.Count != 1)
            throw new ArgumentException("--service-config cannot be combined with other options.");
        if (options.ContainsKey("remove-startup") && options.Keys.Any(k => k is not ("remove-startup" or "port")))
            throw new ArgumentException("Use client --remove-startup --port PORT.");
        return new(mode, options);
    }
}
