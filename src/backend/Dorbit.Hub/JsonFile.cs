using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dorbit.Hub;

// Every store writes a complete snapshot before replacing its previous file.
internal static class JsonFile
{
    private sealed record Snapshot<T>(int Version, T Data);
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    public static T Read<T>(string path, Func<T> create)
    {
        if (!File.Exists(path))
            return create();
        try
        {
            var snapshot = JsonSerializer.Deserialize<Snapshot<T>>(File.ReadAllText(path), Options);
            if (snapshot is null || snapshot.Version != 1 || snapshot.Data is null)
                throw new JsonException();
            return snapshot.Data;
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException($"Unsupported store format: {Path.GetFileName(path)}. This release requires a fresh data directory; no legacy migration is provided.", exception);
        }
    }

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(new Snapshot<T>(1, value), Options);

    public static void Write<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temporary = path + ".tmp";
        File.WriteAllText(temporary, Serialize(value));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(temporary, path, true);
    }
}
