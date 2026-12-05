using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>An AI tool found by its install marker but not checked yet (F8 step 3).</summary>
public sealed record OtherAiTool(string Name, string Path);

/// <summary>
/// "Other AI tools found, not checked yet" (F8 step 3): a curated list of install markers, so an AI tool the
/// scanner does not understand yet shows up instead of being invisible. Existence checks only: nothing is opened
/// or listed beyond the extension folders and the per-user Store package names. Sources are in
/// docs/design-note.md §29; a path no vendor page confirms is marked inferred there.
/// </summary>
public static class OtherAiTools
{
    private sealed record Marker(string Name, Func<ScanEnvironment, string[]> Paths)
    {
        /// <summary>A Store package name prefix (Name_Version_Arch_Resource_Publisher).</summary>
        public string? Package { get; init; }

        /// <summary>An editor extension id prefix, in the VS Code family's extensions folders.</summary>
        public string? Extension { get; init; }
    }

    private static readonly Marker[] Known =
    [
        new("Ollama", e => [Path.Combine(e.LocalAppData, "Programs", "Ollama", "ollama.exe"), Path.Combine(e.UserProfile, ".ollama")]),
        new("ChatGPT desktop", e => [Path.Combine(e.LocalAppData, "Programs", "ChatGPT", "ChatGPT.exe")]) { Package = "OpenAI.ChatGPT" },
        new("Microsoft Copilot app", _ => []) { Package = "Microsoft.Copilot" },
        new("Perplexity", e => [Path.Combine(e.LocalAppData, "Programs", "Perplexity", "Perplexity.exe")]) { Package = "AI.Perplexity" },
        new("Aider", e => [Path.Combine(e.UserProfile, ".local", "bin", "aider.exe"), Path.Combine(e.UserProfile, ".aider.conf.yml")]),
        new("opencode", e => [Path.Combine(e.AppData, "npm", "opencode.cmd"), Path.Combine(e.UserProfile, ".config", "opencode")]),
        new("Goose", e => [Path.Combine(e.LocalAppData, "Programs", "Goose", "Goose.exe"), Path.Combine(e.AppData, "Block", "goose")]),
        new("Kiro", e => [Path.Combine(e.LocalAppData, "Programs", "Kiro", "Kiro.exe"), Path.Combine(e.UserProfile, ".kiro")]),
        new("Zed", e => [Path.Combine(e.LocalAppData, "Programs", "Zed", "Zed.exe")]),
        new("Amazon Q", e => [Path.Combine(e.UserProfile, ".aws", "amazonq")]) { Extension = "amazonwebservices.amazon-q-vscode" },
        new("Qwen Code", e => [Path.Combine(e.AppData, "npm", "qwen.cmd"), Path.Combine(e.UserProfile, ".qwen")]),
        new("Amp", e => [Path.Combine(e.AppData, "npm", "amp.cmd"), Path.Combine(e.UserProfile, ".config", "amp")]),
        new("Crush", e => [Path.Combine(e.AppData, "npm", "crush.cmd"), Path.Combine(e.LocalAppData, "crush")]),
        new("Warp", e => [Path.Combine(e.LocalAppData, "Programs", "Warp", "warp.exe")]),
        new("Tabnine", e => [Path.Combine(e.UserProfile, ".tabnine")]) { Extension = "tabnine.tabnine-vscode" },
        new("Docker Desktop (Ask Gordon AI)", e => [Path.Combine(e.ProgramFiles, "Docker", "Docker", "Docker Desktop.exe")]),
    ];

    private static readonly string[] EditorFolders = [".vscode", ".vscode-insiders", ".cursor", ".windsurf"];

    /// <summary>Every tool on the list, in its order, for the "Not found on this PC" line.</summary>
    public static IReadOnlyList<string> Names { get; } = [.. Known.Select(k => k.Name)];

    public static IReadOnlyList<OtherAiTool> Find(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var env = context.Environment;
        var reader = context.Reader;
        var packages = context.Registry.SubKeyNames(PolicyHive.CurrentUser, FakeApps.FakeAppScanner.PackagesKey, 4096);
        var lister = new SafeDirectoryLister(reader);
        var extensions = EditorFolders
            .SelectMany(root => lister.Walk(Path.Combine(env.UserProfile, root, "extensions"), maxDepth: 0).Entries.Where(e => e.IsDirectory))
            .ToList();

        bool Exists(string path) =>
            reader.Resolve(path, ignoreNeverRead: true).Failure is null || reader.Resolve(path, ignoreNeverRead: true, expectDirectory: true).Failure is null;

        var found = new List<OtherAiTool>();
        foreach (var marker in Known)
        {
            var path = marker.Paths(env).FirstOrDefault(Exists)
                ?? (marker.Package is { } prefix ? packages.FirstOrDefault(p => p.StartsWith(prefix + "_", StringComparison.OrdinalIgnoreCase) || p.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase)) is { } package ? $"Store app {DisplayText.Sanitize(package.Split('_')[0], 80)}" : null : null)
                ?? (marker.Extension is { } id ? extensions.FirstOrDefault(e => e.Name.StartsWith(id + "-", StringComparison.OrdinalIgnoreCase))?.FullPath : null);
            if (path is not null)
            {
                found.Add(new OtherAiTool(marker.Name, path));
            }
        }

        return found;
    }
}
