using System.Text.Json;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.AddOns;

/// <summary>
/// What an editor extension's package.json says about it (VS Code extension manifest:
/// https://code.visualstudio.com/api/references/extension-manifest). Hostile input: read through
/// <see cref="JsonInput"/> with a depth limit, lists capped, wrong types ignored.
/// </summary>
public sealed record ExtensionManifest(string? Publisher, string? Name, string? Version, string? Main, IReadOnlyList<string> ActivationEvents, IReadOnlyList<string> Contributes)
{
    private const int MaxItems = 200;

    /// <summary>
    /// True when the extension runs as soon as the editor starts: "*" or "onStartupFinished"
    /// (https://code.visualstudio.com/api/references/activation-events).
    /// </summary>
    public bool StartsWithEditor => ActivationEvents.Any(e => e is "*" or "onStartupFinished");

    /// <summary>The events that make it start with the editor, for evidence.</summary>
    public IEnumerable<string> StartupEvents => ActivationEvents.Where(e => e is "*" or "onStartupFinished");

    /// <summary>"publisher.name version", or null when the manifest names neither.</summary>
    public string? DisplayId =>
        Publisher is null && Name is null ? null : $"{Publisher ?? "?"}.{Name ?? "?"}{(Version is null ? string.Empty : " " + Version)}";

    public static ExtensionManifest? Parse(ReadOnlySpan<byte> utf8)
    {
        using var parsed = JsonInput.ParseObject(utf8.ToArray(), maxDepth: 32);
        if (!parsed.IsUsable)
        {
            return null;
        }

        var root = parsed.Document!.RootElement;
        var events = root.TryGetProperty("activationEvents", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Take(MaxItems).Select(e => e.GetString()!).ToList()
            : [];
        var contributes = root.TryGetProperty("contributes", out var map) && map.ValueKind == JsonValueKind.Object
            ? map.EnumerateObject().Take(MaxItems).Select(p => p.Name).ToList()
            : [];

        return new ExtensionManifest(Text(root, "publisher"), Text(root, "name"), Text(root, "version"), Text(root, "main"), events, contributes);
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
