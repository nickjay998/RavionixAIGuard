using System.Diagnostics;
using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Projects;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>Whether an agent's program is on this PC (F8).</summary>
public enum InstallState
{
    /// <summary>Neither the program nor its settings were found.</summary>
    NotFound = 0,

    /// <summary>The program was found in a known install place, on PATH, or running.</summary>
    Installed = 1,

    /// <summary>Settings were found but the program was not: what an uninstall leaves behind.</summary>
    SettingsOnly = 2,
}

/// <summary>
/// Where one agent is installed (F8). <see cref="Path"/> is the program when installed, the settings folder
/// when only settings are left, and null when not found. <see cref="Version"/> is read from file metadata,
/// a package.json or a folder name, never by running the program; null when none of them says.
/// </summary>
public sealed record AgentInstall(AgentKind Agent, InstallState State)
{
    public string? Path { get; init; }

    public string? Version { get; init; }

    /// <summary>A short extra fact, such as "Copilot built in".</summary>
    public string? Detail { get; init; }

    /// <summary>The same program found in other places by the folder search (F8 step 2).</summary>
    public IReadOnlyList<string> AlsoAt { get; init; } = [];

    /// <summary>Documented when the install place is in the vendor's docs; inferred otherwise.</summary>
    public PathConfidence Confidence { get; init; }

    /// <summary>
    /// <see cref="Path"/> with the user folder written as %USERPROFILE%, for the saved reports (F8). The window
    /// shows the full path, which never leaves this PC.
    /// </summary>
    public string? ExportPath { get; init; }
}

/// <summary>
/// Finds where each supported agent is installed (F8). Read-only: it checks that files exist, reads version
/// resources and package.json files as data, and lists a few folders. It never runs a program (no
/// <c>--version</c>), follows no links and touches no network. The install places and their sources are in
/// docs/design-note.md §24. Programs are looked for in their known places first, then on PATH (existence
/// only), then in the running-process snapshot. An agent with settings but no program is
/// <see cref="InstallState.SettingsOnly"/>.
/// </summary>
public static class AgentInstalls
{
    /// <summary>The Microsoft Store package publisher id of Claude Desktop, from its package family name.</summary>
    internal const string ClaudeDesktopPublisher = "pzs8sxrjxfjjc";

    /// <summary>VS Code ships Copilot Chat as a built-in extension from 1.116 (code.visualstudio.com/updates/v1_116).</summary>
    internal static ClaudeVersion CopilotBuiltInFrom { get; } = new(1, 116, 0);

    private const int MaxPathDirectories = 64;
    private const int MaxRegistryKeys = 4096;

    /// <summary>Program names looked for on PATH, per agent, when the known places come up empty.</summary>
    private static readonly Dictionary<AgentKind, string[]> PathNames = new()
    {
        [AgentKind.ClaudeCode] = ["claude.exe", "claude.cmd"],
        [AgentKind.Cursor] = ["cursor.cmd"],
        [AgentKind.VsCodeCopilot] = ["code.cmd"],
        [AgentKind.CopilotCli] = ["copilot.exe", "copilot.cmd"],
        [AgentKind.Codex] = ["codex.exe", "codex.cmd"],
        [AgentKind.GeminiCli] = ["gemini.cmd", "gemini.exe"],
        [AgentKind.Windsurf] = ["windsurf.cmd"],
        [AgentKind.OpenClaw] = ["openclaw.cmd"],
        [AgentKind.LmStudio] = ["lms.exe"],
    };

    /// <summary>The agents in the order the window lists them.</summary>
    private static readonly AgentKind[] All =
    [
        AgentKind.ClaudeCode, AgentKind.ClaudeDesktop, AgentKind.Cursor, AgentKind.VsCodeCopilot, AgentKind.CopilotCli, AgentKind.Codex,
        AgentKind.GeminiCli, AgentKind.Windsurf, AgentKind.Cline, AgentKind.RooCode, AgentKind.Continue,
        AgentKind.OpenClaw, AgentKind.LmStudio, AgentKind.JetBrains,
    ];

    public static IReadOnlyList<AgentInstall> Probe(AgentScanContext context, ClaudeScanModel claude, IReadOnlyList<AgentReport> reports, IReadOnlyList<FoundProgram>? found = null)
    {
        found ??= [];
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(claude);
        ArgumentNullException.ThrowIfNull(reports);

        var extensions = VsCodeScanner.Extensions(context).ToList();
        var result = new List<AgentInstall>();
        foreach (var agent in All)
        {
            var report = reports.FirstOrDefault(r => r.Agent == agent);
            var elsewhere = found.Where(p => p.Agent == agent).Select(p => p.Path).ToList();
            var install = Program(agent, context, claude, extensions)
                ?? OnPath(agent, context)
                ?? (elsewhere.Count > 0
                    ? new AgentInstall(agent, InstallState.Installed) { Path = elsewhere[0], Detail = "Found by the folder search", Confidence = PathConfidence.Inferred }
                    : null)
                ?? Running(agent, report);
            if (install is not null)
            {
                result.Add(install with { AlsoAt = [.. elsewhere.Where(p => !string.Equals(p, install.Path, StringComparison.OrdinalIgnoreCase))] });
                continue;
            }

            var settings = SettingsFolder(agent, context.Environment, claude, report);
            result.Add(settings is null
                ? new AgentInstall(agent, InstallState.NotFound)
                : new AgentInstall(agent, InstallState.SettingsOnly) { Path = settings, Confidence = PathConfidence.Documented });
        }

        return [.. result.Select(i => i with { ExportPath = HomeRelative(i.Path, context.Environment.UserProfile) })];
    }

    internal static string? HomeRelative(string? path, string userProfile)
    {
        var home = userProfile.TrimEnd('\\', '/');
        return path is not null && home.Length > 0 && path.StartsWith(home, StringComparison.OrdinalIgnoreCase)
            && (path.Length == home.Length || path[home.Length] is '\\' or '/')
            ? "%USERPROFILE%" + path[home.Length..]
            : path;
    }

    private static AgentInstall? Program(AgentKind agent, AgentScanContext context, ClaudeScanModel claude, List<(string Id, string Name, string Folder)> extensions)
    {
        var env = context.Environment;
        var reader = context.Reader;
        var npm = Path.Combine(env.AppData, "npm");

        AgentInstall? Exe(string path, PathConfidence confidence, string? version = null)
        {
            var probe = reader.Resolve(path, ignoreNeverRead: true);
            return probe.Failure is not null
                ? null
                : new AgentInstall(agent, InstallState.Installed) { Path = probe.FullPath, Version = version ?? FileVersion(probe.FullPath, reader), Confidence = confidence };
        }

        // An npm global package: the .cmd shim when present, else the package folder; the version from package.json.
        AgentInstall? Npm(string package, string shim)
        {
            var folder = Path.Combine([npm, "node_modules", .. package.Split('/')]);
            var version = PackageVersion(Path.Combine(folder, "package.json"), reader);
            if (version is null && reader.Resolve(folder, ignoreNeverRead: true, expectDirectory: true).Failure is not null)
            {
                return null;
            }

            var cmd = reader.Resolve(Path.Combine(npm, shim), ignoreNeverRead: true);
            return new AgentInstall(agent, InstallState.Installed)
            {
                Path = cmd.Failure is null ? cmd.FullPath : folder,
                Version = version,
                Confidence = PathConfidence.Documented,
            };
        }

        AgentInstall? Extension(string id)
        {
            var match = extensions.FirstOrDefault(e => e.Id == id);
            if (match.Folder is null)
            {
                return null;
            }

            // "publisher.name-1.2.3" or "publisher.name-1.2.3-win32-x64".
            var name = Path.GetFileName(match.Folder);
            var rest = name.Length > id.Length + 1 ? name[(id.Length + 1)..] : string.Empty;
            var version = rest.Split('-')[0];
            return new AgentInstall(agent, InstallState.Installed)
            {
                Path = match.Folder,
                Version = version.Length > 0 && char.IsAsciiDigit(version[0]) ? DisplayText.Sanitize(version, 32) : null,
                Detail = $"Extension in {Editor(match.Folder)}",
                Confidence = PathConfidence.Inferred,
            };
        }

        switch (agent)
        {
            case AgentKind.ClaudeCode:
                {
                    var copies = claude.Installation.Copies;
                    var copy = copies.FirstOrDefault(c => c.Kind == ClaudeCode.InstallKind.NativeLauncher)
                        ?? copies.FirstOrDefault(c => c.Kind == ClaudeCode.InstallKind.Npm)
                        ?? (copies.Count > 0 ? copies[0] : null);
                    if (copy is null)
                    {
                        return null;
                    }

                    var path = copy.Kind == ClaudeCode.InstallKind.Npm ? Path.GetDirectoryName(copy.Path) ?? copy.Path : copy.Path;
                    return new AgentInstall(agent, InstallState.Installed)
                    {
                        Path = path,
                        Version = claude.Installation.EffectiveVersion?.ToString(),
                        Confidence = PathConfidence.Documented,
                    };
                }

            case AgentKind.ClaudeDesktop:
                return StorePackage(agent, context, "Claude", ClaudeDesktopPublisher, Path.Combine("app", "claude.exe"))
                    ?? Squirrel(agent, Path.Combine(env.LocalAppData, "AnthropicClaude"), "claude.exe", reader);

            case AgentKind.Cursor:
                return Exe(Path.Combine(env.LocalAppData, "Programs", "cursor", "Cursor.exe"), PathConfidence.Inferred);

            case AgentKind.VsCodeCopilot:
                {
                    var code = Exe(Path.Combine(env.LocalAppData, "Programs", "Microsoft VS Code", "Code.exe"), PathConfidence.Documented)
                        ?? Exe(Path.Combine(env.ProgramFiles, "Microsoft VS Code", "Code.exe"), PathConfidence.Documented);
                    if (code is null)
                    {
                        return null;
                    }

                    var copilotExtension = extensions.Any(e => e.Id is "github.copilot" or "github.copilot-chat" && IsUnder(e.Folder, Path.Combine(env.UserProfile, ".vscode")));
                    var version = ClaudeVersion.TryParse(code.Version);
                    return code with
                    {
                        Detail = copilotExtension ? "Copilot extension installed"
                            : version is not null && version >= CopilotBuiltInFrom ? "Copilot built in"
                            : null,
                    };
                }

            case AgentKind.CopilotCli:
                return Npm("@github/copilot", "copilot.cmd")
                    ?? WinGet(agent, context, "GitHub.Copilot", "copilot.exe");

            case AgentKind.Codex:
                {
                    var bin = new SafeDirectoryLister(reader).Walk(Path.Combine(env.LocalAppData, "OpenAI", "Codex", "bin"), maxDepth: 0);
                    foreach (var folder in bin.Entries.Where(e => e.IsDirectory))
                    {
                        if (Exe(Path.Combine(folder.FullPath, "codex.exe"), PathConfidence.Inferred) is { } app)
                        {
                            return app;
                        }
                    }

                    return Npm("@openai/codex", "codex.cmd");
                }

            case AgentKind.GeminiCli:
                return Npm("@google/gemini-cli", "gemini.cmd");

            case AgentKind.Windsurf:
                return Exe(Path.Combine(env.LocalAppData, "Programs", "Windsurf", "Windsurf.exe"), PathConfidence.Inferred)
                    ?? Extension("codeium.codeium");

            case AgentKind.Cline:
                return Extension("saoudrizwan.claude-dev");

            case AgentKind.RooCode:
                return Extension("rooveterinaryinc.roo-cline");

            case AgentKind.Continue:
                return Extension("continue.continue");

            case AgentKind.OpenClaw:
                // npm global package (docs.openclaw.ai/install); the CLI shim is openclaw.cmd.
                return Npm("openclaw", "openclaw.cmd");

            case AgentKind.LmStudio:
                return Exe(Path.Combine(env.LocalAppData, "Programs", "LM Studio", "LM Studio.exe"), PathConfidence.Inferred);

            case AgentKind.JetBrains:
                {
                    // Program Files\JetBrains\<IDE> <version>\bin\<ide>64.exe; the folder name carries the version.
                    var lister = new SafeDirectoryLister(reader);
                    foreach (var ide in lister.Walk(Path.Combine(env.ProgramFiles, "JetBrains"), maxDepth: 0).Entries.Where(e => e.IsDirectory))
                    {
                        // The IDE's own launcher ("pycharm64.exe" in "PyCharm 2025.3"), not its helpers (jetbrains_client64.exe).
                        var product = ide.Name.Split(' ')[0];
                        var programs = lister.Walk(Path.Combine(ide.FullPath, "bin"), maxDepth: 0).Entries.Where(e => !e.IsDirectory && e.Name.EndsWith("64.exe", StringComparison.OrdinalIgnoreCase)).ToList();
                        var exe = programs.FirstOrDefault(e => e.Name.StartsWith(product, StringComparison.OrdinalIgnoreCase))
                            ?? programs.FirstOrDefault(e => !e.Name.StartsWith("jetbrains_client", StringComparison.OrdinalIgnoreCase) && !e.Name.StartsWith("elevator", StringComparison.OrdinalIgnoreCase));
                        if (exe is not null)
                        {
                            return new AgentInstall(agent, InstallState.Installed)
                            {
                                Path = exe.FullPath,
                                Version = FileVersion(exe.FullPath, reader),
                                Detail = DisplayText.Sanitize(ide.Name, 60),
                                Confidence = PathConfidence.Inferred,
                            };
                        }
                    }

                    var toolbox = lister.Walk(Path.Combine(env.LocalAppData, "JetBrains", "Toolbox", "apps"), maxDepth: 0).Entries.FirstOrDefault(e => e.IsDirectory);
                    return toolbox is null ? null : new AgentInstall(agent, InstallState.Installed) { Path = toolbox.FullPath, Detail = "JetBrains Toolbox", Confidence = PathConfidence.Inferred };
                }

            default:
                return null;
        }
    }

    /// <summary>
    /// A Microsoft Store (MSIX) package for this user, from the per-user package repository in the registry:
    /// readable without admin, unlike the WindowsApps folder. The key name carries the version
    /// (Name_Version_Architecture_ResourceId_PublisherId).
    /// </summary>
    private static AgentInstall? StorePackage(AgentKind agent, AgentScanContext context, string name, string publisher, string program)
    {
        var packages = context.Registry.SubKeyNames(PolicyHive.CurrentUser, FakeApps.FakeAppScanner.PackagesKey, MaxRegistryKeys)
            .Select(k => (Key: k, Parts: k.Split('_')))
            .Where(p => p.Parts.Length == 5
                && string.Equals(p.Parts[0], name, StringComparison.OrdinalIgnoreCase)
                && string.Equals(p.Parts[4], publisher, StringComparison.OrdinalIgnoreCase))
            .Select(p => (p.Key, Version: ClaudeVersion.TryParse(p.Parts[1]), Text: p.Parts[1]))
            .OrderByDescending(p => p.Version)
            .ToList();
        if (packages.Count == 0)
        {
            return null;
        }

        var newest = packages[0];
        var root = context.Registry.ReadString(PolicyHive.CurrentUser, $@"{FakeApps.FakeAppScanner.PackagesKey}\{newest.Key}", "PackageRootFolder", 520);
        string? path = null;
        if (root is { Status: PolicyValueStatus.Ok, Value: { Length: > 0 } folder } && Path.IsPathFullyQualified(folder))
        {
            var exe = context.Reader.Resolve(Path.Combine(folder, program), ignoreNeverRead: true);
            // Registry text is shown, never opened, unless the reader's checks allow it.
            path = exe.Failure is null ? exe.FullPath : DisplayText.Sanitize(folder, 260);
        }

        return new AgentInstall(agent, InstallState.Installed)
        {
            Path = path ?? $@"HKCU\{FakeApps.FakeAppScanner.PackagesKey}\{newest.Key}",
            Version = DisplayText.Sanitize(newest.Text, 32),
            Detail = "Microsoft Store app",
            Confidence = PathConfidence.Inferred,
        };
    }

    /// <summary>A Squirrel install (the older desktop installers): the launcher, with versions in app-x.y.z folders.</summary>
    private static AgentInstall? Squirrel(AgentKind agent, string folder, string program, SafeFileReader reader)
    {
        var exe = reader.Resolve(Path.Combine(folder, program), ignoreNeverRead: true);
        if (exe.Failure is not null)
        {
            return null;
        }

        var version = new SafeDirectoryLister(reader).Walk(folder, maxDepth: 0).Entries
            .Where(e => e.IsDirectory && e.Name.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
            .Select(e => ClaudeVersion.TryParse(e.Name[4..]))
            .Where(v => v is not null)
            .Max();
        return new AgentInstall(agent, InstallState.Installed) { Path = exe.FullPath, Version = version?.ToString(), Confidence = PathConfidence.Inferred };
    }

    /// <summary>A WinGet portable install: the package folder under WinGet\Packages, or its command link.</summary>
    private static AgentInstall? WinGet(AgentKind agent, AgentScanContext context, string packageId, string program)
    {
        var winget = Path.Combine(context.Environment.LocalAppData, "Microsoft", "WinGet");
        var packages = new SafeDirectoryLister(context.Reader).Walk(Path.Combine(winget, "Packages"), maxDepth: 0);
        foreach (var folder in packages.Entries.Where(e => e.IsDirectory && e.Name.StartsWith(packageId + "_", StringComparison.OrdinalIgnoreCase)))
        {
            var exe = context.Reader.Resolve(Path.Combine(folder.FullPath, program), ignoreNeverRead: true);
            if (exe.Failure is null)
            {
                return new AgentInstall(agent, InstallState.Installed) { Path = exe.FullPath, Version = FileVersion(exe.FullPath, context.Reader), Detail = "WinGet", Confidence = PathConfidence.Inferred };
            }
        }

        // WinGet puts a symbolic link in Links. The link is never followed; that it is there is enough.
        var link = context.Reader.Resolve(Path.Combine(winget, "Links", program), ignoreNeverRead: true);
        return link.Failure is null || link.Failure.Status == ReadStatus.ReparsePoint
            ? new AgentInstall(agent, InstallState.Installed) { Path = link.FullPath, Detail = "WinGet", Confidence = PathConfidence.Inferred }
            : null;
    }

    /// <summary>The program on PATH: existence only, plain files only, so Store aliases and other links are skipped.</summary>
    private static AgentInstall? OnPath(AgentKind agent, AgentScanContext context)
    {
        if (!PathNames.TryGetValue(agent, out var names))
        {
            return null;
        }

        foreach (var directory in context.Environment.PathDirectories.Take(MaxPathDirectories))
        {
            if (!Path.IsPathFullyQualified(directory))
            {
                continue;
            }

            foreach (var name in names)
            {
                var probe = context.Reader.Resolve(Path.Combine(directory, name), ignoreNeverRead: true);
                if (probe.Failure is null)
                {
                    return new AgentInstall(agent, InstallState.Installed)
                    {
                        Path = probe.FullPath,
                        Version = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? FileVersion(probe.FullPath, context.Reader) : null,
                        Detail = "Found on PATH",
                        Confidence = PathConfidence.Inferred,
                    };
                }
            }
        }

        return null;
    }

    /// <summary>A running copy proves the program is here even when it lives somewhere unusual.</summary>
    private static AgentInstall? Running(AgentKind agent, AgentReport? report)
    {
        var process = report is { Running.Count: > 0 } ? report.Running[0] : null;
        return process is null
            ? null
            : new AgentInstall(agent, InstallState.Installed) { Path = process.ImagePath, Detail = "Running now", Confidence = PathConfidence.Inferred };
    }

    /// <summary>The folder that holds the settings the scan found, when it found any.</summary>
    private static string? SettingsFolder(AgentKind agent, ScanEnvironment env, ClaudeScanModel claude, AgentReport? report)
    {
        if (agent == AgentKind.ClaudeCode)
        {
            if (claude.User is not null || claude.Inventory.Count > 0 || claude.UserServers.Count > 0)
            {
                return env.ClaudeConfigDir;
            }

            // F8 step 2: settings only in project folders still mean settings are left.
            var project = claude.Projects.FirstOrDefault(p => p.Shared is not null || p.Local is not null);
            return project is null ? null : Path.Combine(project.Root, ".claude");
        }

        if (report is null || !(report.Evidence.Count > 0 || report.Servers.Count > 0 || report.Findings.Count > 0))
        {
            return null;
        }

        var first = report.Evidence.Select(e => e.Path).Concat(report.Findings.Select(f => f.Location.Path)).FirstOrDefault(p => Path.IsPathFullyQualified(p));
        return first is null ? null : Path.HasExtension(first) ? Path.GetDirectoryName(first) : first;
    }

    private static string Editor(string extensionFolder) =>
        extensionFolder.Contains(@"\.cursor\", StringComparison.OrdinalIgnoreCase) ? "Cursor"
        : extensionFolder.Contains(@"\.windsurf\", StringComparison.OrdinalIgnoreCase) ? "Windsurf"
        : extensionFolder.Contains(@"\.vscode-insiders\", StringComparison.OrdinalIgnoreCase) ? "VS Code Insiders"
        : "VS Code";

    private static bool IsUnder(string path, string folder) =>
        path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>The product version from a program's version resource, read as data; nothing is loaded or run.</summary>
    internal static string? FileVersion(string path, SafeFileReader reader)
    {
        try
        {
            reader.RecordOpened(path);
            var info = FileVersionInfo.GetVersionInfo(path);
            var version = ClaudeVersion.TryParse(info.ProductVersion) ?? ClaudeVersion.TryParse(info.FileVersion);
            return version?.ToString();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FileNotFoundException or ArgumentException)
        {
            return null;
        }
    }

    private static string? PackageVersion(string packageJson, SafeFileReader reader)
    {
        var read = reader.ReadAll(packageJson, reader.Limits.MaxConfigBytes);
        if (!read.IsOk)
        {
            return null;
        }

        using var parsed = JsonInput.ParseObject(read.Content, reader.Limits.MaxJsonDepth);
        return parsed.IsUsable && parsed.Document!.RootElement.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String
            ? DisplayText.Sanitize(v.GetString(), 32)
            : null;
    }
}
