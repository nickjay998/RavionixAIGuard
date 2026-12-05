using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.Risk;

/// <summary>Where an item's file sits, as far as the fix advice cares.</summary>
public enum OriginKind
{
    Other = 0,
    Skill = 1,
    Plugin = 2,
    Extension = 3,
}

/// <summary>
/// What an item came with, worked out from its path alone (M6d F4): a Claude Code plugin in the plugin
/// cache (<c>.claude\plugins\cache\&lt;marketplace&gt;\&lt;plugin&gt;\&lt;version&gt;</c>), a skill folder
/// (<c>.claude\skills\&lt;name&gt;</c>, also inside a plugin), or an editor extension
/// (<c>.vscode\extensions\&lt;publisher.name-version&gt;</c> and the same layout for Insiders, VSCodium,
/// Cursor and Windsurf). <see cref="Root"/> is the folder the add-on lives in. Every name is sanitised.
/// </summary>
public sealed partial record ItemOrigin(OriginKind Kind, string Name, string Root, string? Marketplace = null, string? Editor = null)
{
    private static readonly Dictionary<string, string> Editors = new(StringComparer.OrdinalIgnoreCase)
    {
        [".vscode"] = "VS Code",
        [".vscode-insiders"] = "VS Code Insiders",
        [".vscode-oss"] = "VSCodium",
        [".cursor"] = "Cursor",
        [".windsurf"] = "Windsurf",
    };

    /// <summary>A short label for the list, such as "cloudflare skill" or "vercel plugin".</summary>
    public string Label => Kind switch
    {
        OriginKind.Plugin => $"{Name} plugin",
        OriginKind.Skill => $"{Name} skill",
        OriginKind.Extension => $"{Name} extension",
        _ => Name,
    };

    /// <summary>The plugin's id as enabledPlugins spells it ("name@marketplace"), when known.</summary>
    public string? PluginId => Kind == OriginKind.Plugin && Marketplace is not null ? $"{Name}@{Marketplace}" : null;

    public static ItemOrigin Of(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        var parts = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        string RootAt(int last) => string.Join(Path.DirectorySeparatorChar, parts.Take(last + 1));

        // A plugin first: plugins carry their own skills, and the plugin is what the user uninstalls.
        for (var i = parts.Length - 4; i >= 1; i--)
        {
            if (Is(parts[i - 1], "plugins") && Is(parts[i], "cache"))
            {
                return new ItemOrigin(OriginKind.Plugin, Clean(parts[i + 2]), RootAt(i + 3), Clean(parts[i + 1]));
            }
        }

        for (var i = parts.Length - 2; i >= 1; i--)
        {
            if (Is(parts[i], "extensions") && Editors.TryGetValue(parts[i - 1], out var editor))
            {
                return new ItemOrigin(OriginKind.Extension, Clean(Version().Replace(parts[i + 1], string.Empty)), RootAt(i + 1), Editor: editor);
            }

            if (Is(parts[i], "skills") && parts[i - 1].StartsWith('.'))
            {
                return new ItemOrigin(OriginKind.Skill, Clean(parts[i + 1]), RootAt(i + 1));
            }
        }

        // Anything else: the file and the folder it is in (".claude\settings.json").
        var tail = parts.Length >= 2 ? $"{parts[^2]}{Path.DirectorySeparatorChar}{parts[^1]}" : path;
        return new ItemOrigin(OriginKind.Other, Clean(tail), Path.GetDirectoryName(path) ?? path);
    }

    /// <summary>
    /// A short line under each title in a list, so items with the same title can be told apart. It names
    /// the add-on (or the file) and, for an MCP server, the server. When two items with the same title
    /// would still read the same, the file name is added.
    /// </summary>
    public static IReadOnlyList<string> Subtitles(IReadOnlyList<RiskItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);

        var shortLines = items.Select(i => Subtitle(i, withFile: false)).ToList();
        var clash = items.Select((item, n) => (Key: (item.Title, shortLines[n]), n))
            .GroupBy(x => x.Key)
            .Where(g => g.Count() > 1)
            .SelectMany(g => g.Select(x => x.n))
            .ToHashSet();

        return [.. items.Select((item, n) => clash.Contains(n) ? Subtitle(item, withFile: true) : shortLines[n])];
    }

    private static string Subtitle(RiskItem item, bool withFile)
    {
        var origin = Of(item.CopyPath);
        var line = origin.Label;

        // F8 step 2: a project folder's own file names the folder, so copies on other drives read apart.
        if (item.Project is { } project && origin.Kind == OriginKind.Other)
        {
            line = $"{line} in {DisplayText.Sanitize(project, 260)}";
        }

        if (ServerName(item) is { } server)
        {
            line = $"{server} server, in {line}";
        }

        if (withFile && origin.Kind != OriginKind.Other && !string.Equals(origin.Root.TrimEnd('\\', '/'), item.CopyPath.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
        {
            line = $"{line}: {Clean(Path.GetFileName(item.CopyPath.TrimEnd('\\', '/')))}";
        }

        return item.ProgramNotInstalled ? $"{line} (program not installed)" : line;
    }

    private static string? ServerName(RiskItem item)
    {
        var key = item.Sources.FirstOrDefault(s => string.Equals(s.Location.Path, item.CopyPath, StringComparison.OrdinalIgnoreCase))?.Location.Key;
        if (key is null)
        {
            return null;
        }

        var parts = key.Split('/');
        var at = Array.FindIndex(parts, p => p is "mcpServers" or "mcp_servers" or "servers");
        return at >= 0 && at + 1 < parts.Length && parts[at + 1].Length > 0
            ? Clean(parts[at + 1].Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal))
            : null;
    }

    private static bool Is(string part, string name) => string.Equals(part, name, StringComparison.OrdinalIgnoreCase);

    private static string Clean(string text) => DisplayText.Sanitize(text, 80);

    /// <summary>The version an editor puts after an extension's id: "-2026.8.0" or "-1.38.0-win32-x64".</summary>
    [GeneratedRegex(@"-\d+(\.\d+)+.*$", RegexOptions.CultureInvariant)]
    private static partial Regex Version();
}
