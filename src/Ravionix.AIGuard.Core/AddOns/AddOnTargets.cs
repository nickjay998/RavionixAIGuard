using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.AddOns;

/// <summary>
/// Works out what to inspect: Claude Code's inventory (skills, sub-agents, commands, rules, instruction
/// files, plugins), other agents' instruction and rules files, and the locally installed code of MCP
/// servers. Paths come from configs and are data: each is checked by the reader like any other path.
/// </summary>
public static class AddOnTargets
{
    /// <summary>Project-root instruction and rules files other agents read (docs for each agent, section 2.2).</summary>
    private static readonly (string Relative, AgentKind Agent, bool Folder)[] ProjectFiles =
    [
        ("GEMINI.md", AgentKind.GeminiCli, false),
        (".cursorrules", AgentKind.Cursor, false),
        (Path.Combine(".cursor", "rules"), AgentKind.Cursor, true),
        (Path.Combine(".github", "copilot-instructions.md"), AgentKind.VsCodeCopilot, false),
        (Path.Combine(".github", "instructions"), AgentKind.VsCodeCopilot, true),
        (".windsurfrules", AgentKind.Windsurf, false),
        (Path.Combine(".windsurf", "rules"), AgentKind.Windsurf, true),
        (".clinerules", AgentKind.Cline, false),
        (Path.Combine(".roo", "rules"), AgentKind.RooCode, true),
        (Path.Combine(".continue", "rules"), AgentKind.Continue, true),
        (Path.Combine(".codex", "skills"), AgentKind.Codex, true),
    ];

    private static readonly HashSet<string> ScriptRunners = new(StringComparer.OrdinalIgnoreCase)
    {
        "node", "node.exe", "python", "python.exe", "python3", "py", "py.exe", "bun", "bun.exe", "deno", "deno.exe", "tsx", "ts-node", "pwsh", "powershell", "powershell.exe",
    };

    public static List<AddOnTarget> Collect(ClaudeScanModel claude, AgentScanContext context, IEnumerable<McpServer> servers)
    {
        ArgumentNullException.ThrowIfNull(claude);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(servers);

        var targets = new List<AddOnTarget>();

        foreach (var item in claude.Inventory)
        {
            var (kind, path, folder) = item.Kind switch
            {
                InventoryKind.Skill => (AddOnKind.Skill, Path.GetDirectoryName(item.Path) ?? item.Path, true),
                InventoryKind.SubAgent => (AddOnKind.SubAgent, item.Path, false),
                InventoryKind.Command => (AddOnKind.Command, item.Path, false),
                InventoryKind.Rule or InventoryKind.OutputStyle => (AddOnKind.Rule, item.Path, false),
                InventoryKind.Plugin => (AddOnKind.Plugin, item.Path, true),
                _ => (AddOnKind.Instructions, item.Path, false),
            };

            if (Path.IsPathFullyQualified(path))
            {
                targets.Add(new AddOnTarget(AgentKind.ClaudeCode, kind, item.Name, path, folder, item.Scope, item.Project));
            }
        }

        var env = context.Environment;
        foreach (var (path, agent, name, folder) in new[]
        {
            (Path.Combine(env.CodexHome, "AGENTS.md"), AgentKind.Codex, "Codex AGENTS.md", false),
            (Path.Combine(env.CodexHome, "skills"), AgentKind.Codex, "Codex skills", true),
            (Path.Combine(env.CodexHome, "rules"), AgentKind.Codex, "Codex rules", true),
            (Path.Combine(env.UserProfile, ".gemini", "GEMINI.md"), AgentKind.GeminiCli, "Gemini GEMINI.md", false),
            (Path.Combine(env.UserProfile, ".gemini", "extensions"), AgentKind.GeminiCli, "Gemini extensions", true),
            (Path.Combine(env.UserProfile, ".cursor", "rules"), AgentKind.Cursor, "Cursor user rules", true),
        })
        {
            targets.Add(new AddOnTarget(agent, folder ? AddOnKind.Extension : AddOnKind.Instructions, name, path, folder, ConfigScope.User));
        }

        foreach (var project in context.Projects)
        {
            foreach (var (relative, agent, folder) in ProjectFiles)
            {
                targets.Add(new AddOnTarget(agent, folder ? AddOnKind.Rule : AddOnKind.Instructions, relative, Path.Combine(project, relative), folder, ConfigScope.Project, project));
            }
        }

        foreach (var server in servers.Where(s => !s.Disabled))
        {
            foreach (var package in PackageFolders(server, context))
            {
                targets.Add(new AddOnTarget(server.Agent, AddOnKind.McpPackage, $"{server.Name} ({Path.GetFileName(package)})", package, true, server.Source.Scope, server.Source.Project));
            }

            foreach (var module in PythonPackages.Locate(server, context))
            {
                var isFile = module.EndsWith(".py", StringComparison.OrdinalIgnoreCase);
                targets.Add(new AddOnTarget(server.Agent, AddOnKind.McpPackage, $"{server.Name} ({Path.GetFileName(module)})", module, !isFile, server.Source.Scope, server.Source.Project));
            }
        }

        targets.AddRange(Extensions(context));
        return targets;
    }

    /// <summary>
    /// Editor extension folders (G1): %USERPROFILE%\.vscode\extensions
    /// (https://code.visualstudio.com/docs/configure/extensions/extension-marketplace) and the same layout
    /// for VS Code Insiders, VSCodium, Cursor and Windsurf. One add-on per extension folder, named from
    /// its package.json. A folder moved with --extensions-dir is not found (stated in the report).
    /// </summary>
    internal static IEnumerable<AddOnTarget> Extensions(AgentScanContext context)
    {
        var home = context.Environment.UserProfile;
        var lister = new SafeDirectoryLister(context.Reader);
        foreach (var (folder, agent) in new[]
        {
            (".vscode", AgentKind.VsCodeCopilot), (".vscode-insiders", AgentKind.VsCodeCopilot), (".vscode-oss", AgentKind.VsCodeCopilot),
            (".cursor", AgentKind.Cursor), (".windsurf", AgentKind.Windsurf),
        })
        {
            foreach (var extension in lister.Walk(Path.Combine(home, folder, "extensions"), maxDepth: 0).Entries.Where(e => e.IsDirectory).Take(MaxExtensions))
            {
                var read = context.Reader.ReadAll(Path.Combine(extension.FullPath, "package.json"), context.Reader.Limits.MaxConfigBytes);
                var manifest = read.IsOk ? ExtensionManifest.Parse(read.Content.Span) : null;
                yield return new AddOnTarget(agent, AddOnKind.Extension, manifest?.DisplayId ?? extension.Name, extension.FullPath, true, ConfigScope.User, Manifest: manifest);
            }
        }
    }

    private const int MaxExtensions = 1_000;

    /// <summary>
    /// Where an MCP server's code lives on disk, when it can be found without running anything:
    /// the package around a local script ("node C:\tools\x\index.js"), a global npm install, or the
    /// npx cache (%LOCALAPPDATA%\npm-cache\_npx, inferred). Remote servers and uvx packages have no local
    /// code we can find; the report says runtime tool descriptions were not checked.
    /// </summary>
    internal static IEnumerable<string> PackageFolders(McpServer server, AgentScanContext context)
    {
        var env = context.Environment;
        var command = Path.GetFileName(server.Command ?? string.Empty);
        var args = server.Args;

        if (ScriptRunners.Contains(command))
        {
            foreach (var arg in args.Where(a => !a.StartsWith('-')))
            {
                var path = arg.Trim('"', '\'').Replace('/', '\\');
                if (path.StartsWith("~\\", StringComparison.Ordinal))
                {
                    path = Path.Combine(env.UserProfile, path[2..]);
                }

                if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
                {
                    continue;
                }

                var probe = context.Reader.Probe(path);
                if (!probe.IsOk)
                {
                    continue;
                }

                yield return PackageRoot(context.Reader, Path.GetDirectoryName(probe.Path)!);
                break;
            }
        }

        var package = NpxPackage(command, args);
        if (package is null)
        {
            yield break;
        }

        var global = Path.Combine(env.AppData, "npm", "node_modules", package);
        if (context.Reader.Resolve(global, ignoreNeverRead: false, expectDirectory: true).Failure is null)
        {
            yield return global;
        }

        var lister = new SafeDirectoryLister(context.Reader);
        foreach (var cache in lister.Walk(Path.Combine(env.LocalAppData, "npm-cache", "_npx"), maxDepth: 0).Entries.Where(e => e.IsDirectory).Take(500))
        {
            var candidate = Path.Combine(cache.FullPath, "node_modules", package);
            if (context.Reader.Resolve(candidate, ignoreNeverRead: false, expectDirectory: true).Failure is null)
            {
                yield return candidate;
            }
        }
    }

    /// <summary>"npx -y @scope/name@1.2.3" gives "@scope\name"; non-npx commands give null.</summary>
    internal static string? NpxPackage(string command, IReadOnlyList<string> args)
    {
        var tokens = new List<string> { command };
        tokens.AddRange(args);
        var at = tokens.FindIndex(t => Path.GetFileNameWithoutExtension(t) is "npx" or "bunx" or "pnpx");
        if (at < 0)
        {
            return null;
        }

        var spec = tokens.Skip(at + 1).FirstOrDefault(t => !t.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(spec))
        {
            return null;
        }

        var versionAt = spec.LastIndexOf('@');
        var name = versionAt > 0 ? spec[..versionAt] : spec;
        return name.Contains("..", StringComparison.Ordinal) || name.Contains(':', StringComparison.Ordinal) ? null : name.Replace('/', '\\');
    }

    /// <summary>The nearest folder (up to four levels up) holding package.json or pyproject.toml, else the script's folder.</summary>
    private static string PackageRoot(SafeFileReader reader, string folder)
    {
        var current = folder;
        for (var i = 0; i < 4 && current is not null; i++)
        {
            if (reader.Probe(Path.Combine(current, "package.json")).IsOk || reader.Probe(Path.Combine(current, "pyproject.toml")).IsOk)
            {
                return current;
            }

            current = Path.GetDirectoryName(current);
        }

        return folder;
    }
}
