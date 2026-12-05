namespace Ravionix.AIGuard.Core.IO;

/// <summary>
/// Places the scanner never opens (promise 1, plus credential files per the reviewer's ruling).
/// <para>
/// Enforced inside <see cref="SafeFileReader"/> and <see cref="SafeDirectoryLister"/>, so no caller
/// can forget it. Matching is on the canonical full path, case-insensitive, after the path has been
/// resolved, so "..", mixed case, trailing dots and trailing separators do not get around it.
/// </para>
/// <para>
/// Two kinds of rule. Claude Code's folder is refused by named subfolder (it is the M1 contract and
/// its layout is documented). Every other agent's data folder is refused <i>except</i> for a short
/// allow-list of config files: agents keep adding new history, cache and session stores, and an
/// allow-list fails closed when they do.
/// </para>
/// </summary>
public sealed class NeverReadPolicy
{
    /// <summary>Folders under the Claude Code config folder that hold conversations or session data.</summary>
    public static readonly IReadOnlyList<string> ClaudeConfigFolders =
    [
        "projects", "file-history", "paste-cache", "image-cache", "uploads", "shell-snapshots",
        "session-env", "sessions", "tasks", "plans", "todos", "debug", "logs", "usage-data",
        "feedback", "feedback-bundles", "dev-mods", "statsig", "backups",
    ];

    /// <summary>Files under the Claude Code config folder that are never opened.</summary>
    public static readonly IReadOnlyList<string> ClaudeConfigFiles =
    [
        "history.jsonl",
        ".credentials.json",
    ];

    private readonly List<Rule> _rules = [];

    /// <summary>Where cloud placeholders may be read (<see cref="CloudFiles"/>); carried here so every reader has them.</summary>
    public IReadOnlyList<string> CloudRoots { get; }
    private readonly Dictionary<string, string> _files = new(StringComparer.OrdinalIgnoreCase);

    public NeverReadPolicy(ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        CloudRoots = environment.CloudRoots;

        AddClaudeFolder(environment.ClaudeConfigDir);

        // When CLAUDE_CONFIG_DIR moves the folder, the default one may still hold old sessions.
        var defaultClaude = Path.Combine(environment.UserProfile, ".claude");
        if (!string.Equals(Normalize(defaultClaude), Normalize(environment.ClaudeConfigDir), StringComparison.OrdinalIgnoreCase))
        {
            AddClaudeFolder(defaultClaude);
        }

        AddFolder(Path.Combine(environment.AppData, "Anthropic"), "Anthropic profile credentials");

        foreach (var (root, reason, allowed) in AgentDataFolders(environment))
        {
            _rules.Add(new Rule(Normalize(root), reason, allowed.Select(a => a.Replace('/', '\\').TrimStart('\\')).ToArray()));
        }

        // Claude Desktop's MSIX build keeps its data under a hashed package folder.
        _rules.Add(new Rule(
            Normalize(Path.Combine(environment.LocalAppData, "Packages")),
            "Claude Desktop (Store) app data",
            null,
            relative =>
            {
                var parts = relative.Split('\\');
                return parts.Length > 1 && parts[0].StartsWith("Claude_", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(string.Join('\\', parts.Skip(1)), @"LocalCache\Roaming\Claude\claude_desktop_config.json", StringComparison.OrdinalIgnoreCase);
            }));
    }

    /// <summary>
    /// Each agent's data folder and the only entries in it the scanner may open. A trailing "\" allows a
    /// whole subfolder; "*" matches one path segment. Paths from docs/design-note.md section 2.2.
    /// </summary>
    internal static IEnumerable<(string Root, string Reason, string[] Allowed)> AgentDataFolders(ScanEnvironment e)
    {
        var home = e.UserProfile;

        yield return (Path.Combine(e.AppData, "Claude"), "Claude Desktop app data (chats, logs, caches)",
            ["claude_desktop_config.json", @"Claude Extensions\", @"Claude Extensions Settings\", "extensions-installations.json"]);

        foreach (var code in new[] { "Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf" })
        {
            yield return (Path.Combine(e.AppData, code), $"{code} app data (chat history, workspace state)",
            [
                @"User\settings.json", @"User\mcp.json", @"User\profiles\*\settings.json", @"User\profiles\*\mcp.json",
                @"User\globalStorage\saoudrizwan.claude-dev\settings\",
                @"User\globalStorage\rooveterinaryinc.roo-cline\settings\",
                @"User\globalStorage\kilocode.kilo-code\settings\",
            ]);
        }

        yield return (Path.Combine(home, ".cursor"), "Cursor data (chats, project state)",
            ["mcp.json", "permissions.json", "sandbox.json", "cli-config.json", @"rules\", @"extensions\"]);

        foreach (var copilot in Distinct(Path.Combine(home, ".copilot"), e.CopilotHomeOverride))
        {
            yield return (copilot, "GitHub Copilot CLI data (sessions, history)", ["mcp-config.json", "config.json"]);
        }

        foreach (var codex in Distinct(Path.Combine(home, ".codex"), e.CodexHomeOverride))
        {
            yield return (codex, "Codex data (sessions, history, credentials, memories)",
                ["config.toml", "managed_config.toml", "hooks.json", "AGENTS.md", "AGENTS.override.md", @"rules\", @"skills\", @"plugins\", "version.json"]);
        }

        yield return (Path.Combine(home, ".gemini"), "Gemini CLI data (chats, checkpoints, credentials)",
            ["settings.json", "GEMINI.md", @"extensions\", @"commands\", @"policies\"]);

        yield return (Path.Combine(home, ".codeium"), "Windsurf data (Cascade conversations, memories)",
            [@"windsurf\mcp_config.json", @"windsurf-next\mcp_config.json"]);

        yield return (Path.Combine(e.AppData, "devin"), "Devin Desktop data", ["mcp_config.json"]);

        yield return (Path.Combine(home, ".cline"), "Cline data (tasks, conversations)", [@"data\settings\"]);

        yield return (Path.Combine(home, ".continue"), "Continue data (sessions, dev data, index)",
            ["config.yaml", "config.json", ".continuerc.json", @"mcpServers\"]);

        // F8 step 3. OpenClaw keeps chats, credentials, its device identity and a state database in its folder
        // (docs.openclaw.ai/help/faq/where-things-live-on-disk); only its settings, the legacy approvals file,
        // the gateway launchers and the extensions are opened.
        foreach (var openClaw in Distinct(Path.Combine(home, ".openclaw"), e.OpenClawStateDirOverride))
        {
            yield return (openClaw, "OpenClaw data (chats, credentials, identity, state, logs)",
                ["openclaw.json", "exec-approvals.json", "gateway.cmd", "gateway.vbs", @"extensions\"]);
        }

        yield return (Path.Combine(home, ".lmstudio"), "LM Studio data (conversations, models, credentials)", ["mcp.json", "settings.json"]);
        yield return (Path.Combine(e.AppData, "LM Studio"), "LM Studio app data", []);
        yield return (Path.Combine(e.AppData, "JetBrains"), "JetBrains IDE settings (AI chats, project state)", ["*", @"*\plugins\"]);
        yield return (Path.Combine(e.LocalAppData, "JetBrains"), "JetBrains caches and logs (AI chat history)", [@"Toolbox\apps", @"Toolbox\apps\"]);
        yield return (Path.Combine(home, ".junie"), "Junie data (sessions)", [@"mcp\mcp.json"]);
    }

    private static IEnumerable<string> Distinct(string first, string? second) =>
        string.IsNullOrWhiteSpace(second) || string.Equals(first, second, StringComparison.OrdinalIgnoreCase) ? [first] : [first, second];

    /// <summary>True when the path must not be opened or listed. <paramref name="reason"/> says why.</summary>
    public bool IsRefused(string path, out string reason)
    {
        reason = string.Empty;
        string full;

        try
        {
            full = Normalize(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            reason = "The path could not be resolved.";
            return true;
        }

        if (_files.TryGetValue(full, out var fileReason))
        {
            reason = fileReason;
            return true;
        }

        // Heap snapshots hold the full conversation and any credentials the process held.
        if (full.EndsWith(".heapsnapshot", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Heap snapshot (holds conversation content)";
            return true;
        }

        foreach (var rule in _rules)
        {
            string relative;
            if (string.Equals(full, rule.Root, StringComparison.OrdinalIgnoreCase))
            {
                relative = string.Empty;
            }
            else if (full.StartsWith(rule.Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                relative = full[(rule.Root.Length + 1)..];
            }
            else
            {
                continue;
            }

            if (rule.Custom is not null)
            {
                if (rule.Custom(relative))
                {
                    reason = rule.Reason;
                    return true;
                }

                continue;
            }

            // The folder itself may be listed when it has an allow-list; its contents only as allowed.
            if (rule.Allowed is not null && (relative.Length == 0 || IsAllowed(relative, rule.Allowed)))
            {
                continue;
            }

            reason = rule.Reason;
            return true;
        }

        return false;
    }

    /// <summary>Folder roots and files on the list, for the privacy page and the report.</summary>
    public IEnumerable<string> Describe() =>
        _rules.Select(r => r.Allowed is null ? r.Root + Path.DirectorySeparatorChar : $"{r.Root}{Path.DirectorySeparatorChar} (except: {string.Join(", ", r.Allowed)})")
            .Concat(_files.Keys)
            .Append("*.heapsnapshot");

    internal static string Normalize(string path)
    {
        if (path.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("Embedded NUL.", nameof(path));
        }

        // Win32 strips trailing dots and spaces from each segment, so "projects." reaches "projects".
        // Strip them here too so the comparison sees what Windows will open.
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var segments = full.Split(Path.DirectorySeparatorChar);
        for (var i = 1; i < segments.Length; i++)
        {
            segments[i] = segments[i].TrimEnd('.', ' ');
        }

        return string.Join(Path.DirectorySeparatorChar, segments);
    }

    /// <summary>
    /// An allowed folder ("rules\") admits itself and everything below it. Ancestors of an allowed
    /// entry ("User", "User\globalStorage") admit only themselves, so they can be walked down to it.
    /// </summary>
    private static bool IsAllowed(string relative, string[] allowed)
    {
        var parts = relative.Split('\\');
        foreach (var pattern in allowed)
        {
            var isFolder = pattern.EndsWith('\\');
            var patternParts = pattern.TrimEnd('\\').Split('\\');

            if (parts.Length < patternParts.Length)
            {
                // An ancestor of the allowed entry: only the folder itself, which listing needs.
                if (SegmentsMatch(parts, patternParts, parts.Length))
                {
                    return true;
                }

                continue;
            }

            if (!SegmentsMatch(parts, patternParts, patternParts.Length))
            {
                continue;
            }

            if (parts.Length == patternParts.Length || isFolder)
            {
                return true;
            }
        }

        return false;
    }

    private static bool SegmentsMatch(string[] parts, string[] pattern, int count)
    {
        for (var i = 0; i < count; i++)
        {
            if (pattern[i] != "*" && !string.Equals(parts[i], pattern[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private void AddClaudeFolder(string claude)
    {
        foreach (var folder in ClaudeConfigFolders)
        {
            AddFolder(Path.Combine(claude, folder), "Claude Code conversation or session data");
        }

        AddFile(Path.Combine(claude, "history.jsonl"), "Claude Code prompt history");
        AddFile(
            Path.Combine(claude, ".credentials.json"),
            "Claude Code login credentials (checked for existence and permissions only)");
    }

    private void AddFolder(string root, string reason) => _rules.Add(new Rule(Normalize(root), reason, null));

    private void AddFile(string file, string reason) => _files[Normalize(file)] = reason;

    private sealed record Rule(string Root, string Reason, string[]? Allowed, Func<string, bool>? Custom = null);
}
