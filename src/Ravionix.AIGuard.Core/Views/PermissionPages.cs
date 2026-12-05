using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.Views;

/// <summary>
/// One line on a "See all permissions" page (F8.3). <see cref="Text"/> is already masked: no secret reaches it.
/// <see cref="FilePath"/> is the settings file it comes from, for "Open file"; null when it is not a file.
/// </summary>
public sealed record PermissionLine(string Text)
{
    /// <summary>"from .claude\settings.local.json in this folder", "from your main settings", "from managed settings".</summary>
    public string? Source { get; init; }

    public string? FilePath { get; init; }

    /// <summary>F9: the entry's pointer in <see cref="FilePath"/> (a rule or a hook), so the window can offer to remove it.</summary>
    public string? Key { get; init; }

    /// <summary>Written in a file but not in force here (ignored, overridden, blocked).</summary>
    public bool Struck { get; init; }

    /// <summary>Why it is struck, or a short fact about it ("Not used while Claude Code is in auto mode").</summary>
    public string? Note { get; init; }

    /// <summary>A token, key or password was masked in <see cref="Text"/>.</summary>
    public bool ContainsToken { get; init; }

    /// <summary>How much freedom the line gives, for its colour; <see cref="AgentLevel.CantTell"/> is neutral.</summary>
    public AgentLevel Tone { get; init; }
}

/// <summary>A group of lines. <see cref="EmptyText"/> shows when there are none ("None"); without it, an empty section is hidden.</summary>
public sealed record PermissionSection(string Heading, IReadOnlyList<PermissionLine> Lines)
{
    public string? Note { get; init; }

    public string? EmptyText { get; init; }
}

/// <summary>Everything an agent may do in one place: its main settings, or one folder (F8.3).</summary>
public sealed record PermissionPage(AgentKind Agent, string Title, string? Path, AgentLevel Level, string LevelText, string Why, IReadOnlyList<PermissionSection> Sections)
{
    public string? CopyOf { get; init; }

    public IReadOnlyList<string> Copies { get; init; } = [];

    public string? TrustNote { get; init; }
}

/// <summary>
/// F8.3: the "See all permissions" page, built from what the scan already read; nothing is read here. For Claude
/// Code it is the effective result for the folder (or the main settings): every rule from every file that
/// applies, de-duplicated, with the file it comes from, the riskiest first, and what Claude Code ignores shown
/// struck through. Every line goes through <see cref="PermissionText.Mask"/>, so no secret reaches the page.
/// </summary>
public static class PermissionPages
{
    private const string Ignored = "Claude Code ignores this here";

    public static PermissionPage ClaudeMain(MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var card = AgentLevels.Build(result).Cards.FirstOrDefault(c => c.Agent == AgentKind.ClaudeCode);
        var page = Claude(result.ClaudeCode, project: null);
        return page with
        {
            Title = "Claude Code: main settings",
            Level = card?.MainLevel ?? AgentLevel.CantTell,
            LevelText = card is null ? AgentLevels.Label(AgentLevel.CantTell) : card.NotInstalled ? AgentLevels.NotInstalledLabel : AgentLevels.Label(card.MainLevel),
            Why = card?.Why ?? string.Empty,
        };
    }

    public static PermissionPage ClaudeFolder(MachineScanResult result, string root)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(root);
        var project = result.ClaudeCode.Model.Projects.First(p => string.Equals(p.Root, root, StringComparison.OrdinalIgnoreCase));
        var (row, copyOf) = Row(result, AgentKind.ClaudeCode, root);
        var page = Claude(result.ClaudeCode, project);
        return page with
        {
            Title = $"Claude Code in {DisplayText.Sanitize(Path.GetFileName(Path.TrimEndingDirectorySeparator(root)), 80)}",
            Path = root,
            Level = row?.PillLevel ?? AgentLevel.CantTell,
            LevelText = row?.PillText ?? AgentLevels.Label(AgentLevel.CantTell),
            Why = row?.Why ?? string.Empty,
            CopyOf = copyOf,
            Copies = copyOf is null ? row?.Copies ?? [] : [],
            TrustNote = "Applies once you trust this folder in Claude Code." + project.Trust switch
            {
                TrustState.Trusted => " You have trusted it.",
                TrustState.NotTrusted => " You have not trusted it yet.",
                _ => string.Empty,
            },
        };
    }

    /// <summary>Another agent: whatever its scanner knows, and an honest "Can't tell" for the rest.</summary>
    public static PermissionPage Other(MachineScanResult result, AgentKind agent, string? root)
    {
        ArgumentNullException.ThrowIfNull(result);
        var card = AgentLevels.Build(result).Cards.FirstOrDefault(c => c.Agent == agent);
        var report = result.Agents.FirstOrDefault(a => a.Agent == agent);
        var name = card?.Name ?? CrossAgentRules.Display(agent);
        bool Here(string? project) => root is null ? project is null : string.Equals(project, root, StringComparison.OrdinalIgnoreCase);

        var sections = new List<PermissionSection>();
        if (report is not null)
        {
            var findings = report.Findings
                .Where(f => Here(f.Project) && f.Severity > Severity.Ok && !f.RuleId.Contains("-FILE-", StringComparison.Ordinal) && !f.RuleId.StartsWith("SEC-", StringComparison.Ordinal))
                .OrderByDescending(f => f.Severity)
                .Select(f => Line(f.Title, f.Location.Path, f.Scope, root) with { Tone = f.Severity switch { Severity.High => AgentLevel.ALotOfFreedom, Severity.Medium => AgentLevel.SomeFreedom, _ => AgentLevel.CantTell } })
                .DistinctBy(l => (l.Text, l.FilePath))
                .ToList();
            sections.Add(new PermissionSection("What its settings allow", findings) { EmptyText = "Nothing beyond its defaults." });

            if (root is null && report.Settings.Count > 0)
            {
                sections.Add(new PermissionSection("Settings we can read", [.. report.Settings.Where(s => s.Key != "exec.text").Select(s => new PermissionLine(PermissionText.Mask(SettingLine(s.Key, s.Value), out _)) { Source = "from its main settings" })]));
            }

            sections.Add(Servers([.. report.Servers.Where(s => Here(s.Source.Project))], root, approved: null));
        }

        var cantTell = new List<PermissionLine>();
        if (card is { Level: AgentLevel.CantTell })
        {
            cantTell.Add(new PermissionLine(card.Why));
        }

        if (report?.ApprovalSummary is { } summary)
        {
            cantTell.Add(new PermissionLine(DisplayText.Sanitize(summary, 300)));
        }

        sections.Add(new PermissionSection("What we can't see", cantTell));

        var (row, copyOf) = root is null ? (null, null) : Row(result, agent, root);
        return new PermissionPage(
            agent,
            root is null ? $"{name}: main settings" : $"{name} in {DisplayText.Sanitize(Path.GetFileName(Path.TrimEndingDirectorySeparator(root)), 80)}",
            root,
            root is null ? card?.MainLevel ?? AgentLevel.CantTell : row?.PillLevel ?? AgentLevel.CantTell,
            root is null ? card is null ? AgentLevels.Label(AgentLevel.CantTell) : card.NotInstalled ? AgentLevels.NotInstalledLabel : AgentLevels.Label(card.MainLevel) : row?.PillText ?? AgentLevels.Label(AgentLevel.CantTell),
            root is null ? card?.Why ?? string.Empty : row?.Why ?? string.Empty,
            [.. sections.Where(s => s.Lines.Count > 0 || s.EmptyText is not null)])
        {
            CopyOf = copyOf,
            Copies = copyOf is null ? row?.Copies ?? [] : [],
        };
    }

    /// <summary>A setting the scanner recorded, in plain words where it has a name for it (F8 step 3).</summary>
    private static string SettingLine(string key, string value) => key switch
    {
        "gateway.bind" => $"Gateway listens on: {(value == "loopback" ? "this PC only" : value)}",
        "gateway.auth" => $"Gateway sign-in: {value}",
        "gateway.tailscale" => $"Tailscale sharing: {value}",
        "tools.profile" => $"Tool profile: {value}",
        "exec" => $"Commands: {OpenClawScanner.ExecText(value)}",
        "exec.text" => string.Empty,
        "channels" => $"Channels: {value}",
        "who" => $"Who can message it: {value}",
        "workspace" => $"Works in: {value}",
        "plugins" => $"Plugins allowed: {value}",
        "extensions" => $"Extensions: {value}",
        "autostart" => $"Starts on its own: {value}",
        "approvals.defaults" => $"Command approvals (legacy file): {value}",
        "confirm" => $"Tool calls: {(value == "never" ? "never asks" : value == "asks" ? "asks first" : value)}",
        "ides" => $"IDEs: {value}",
        "aiAssistant" => $"AI Assistant: {value}",
        "junie" => $"Junie: {value}",
        _ => $"{key} = {value}",
    };

    /// <summary>The folder's row on the card, or its original's row when it is a copy.</summary>
    private static (AgentFolder? Row, string? CopyOf) Row(MachineScanResult result, AgentKind agent, string root)
    {
        var folders = AgentLevels.Build(result).Cards.FirstOrDefault(c => c.Agent == agent)?.Folders ?? [];
        var own = folders.FirstOrDefault(f => string.Equals(f.Path, root, StringComparison.OrdinalIgnoreCase));
        if (own is not null)
        {
            return (own, own.CopyOf);
        }

        var original = folders.FirstOrDefault(f => f.Copies.Contains(root, StringComparer.OrdinalIgnoreCase));
        return (original, original?.Path);
    }

    private static PermissionPage Claude(ClaudeScanResult scan, ClaudeProjectModel? project)
    {
        var model = scan.Model;
        var folderDocs = project?.Documents.ToList() ?? [];
        var chain = model.AppliedManaged
            .Concat(model.UserPolicyApplied ? [model.UserPolicy!] : [])
            .Concat(folderDocs)
            .Concat(model.User is null ? [] : [model.User])
            .ToList();
        var locks = ClaudeRules.Locks.From(model, chain);
        var posture = ClaudePosture.For(model, project);
        var mode = posture.EffectiveMode;
        var root = project?.Root;
        var sections = new List<PermissionSection>
        {
            Mode(chain, locks, posture, root),
        };

        // Rules: merged across every file that applies, the first (strongest) copy of each kept.
        var rulesIgnored = locks.ManagedRulesOnly;
        var shellDenied = chain.SelectMany(d => d.Rules).Any(r => r.List == RuleList.Deny && AgentLevels.IsWholeShell(r.Text));
        IEnumerable<PermissionRule> Rules(RuleList list) => chain.SelectMany(d => d.Rules).Where(r => r.List == list).DistinctBy(r => r.Text.Trim(), StringComparer.Ordinal);
        PermissionLine RuleLine(PermissionRule rule)
        {
            var line = Line(rule.Text, rule.Source.Path, rule.Source.Scope, root) with { Key = rule.Key };
            return rulesIgnored && rule.Source.Scope != ConfigScope.Managed ? line with { Struck = true, Note = "Managed policy ignores this rule" } : line;
        }

        var allows = Rules(RuleList.Allow)
            .Select(rule =>
            {
                var whole = AgentLevels.IsWholeShell(rule.Text);
                var risk = PermissionRuleClassifier.Classify(rule.Text).Risk;
                var line = RuleLine(rule) with
                {
                    Tone = whole ? AgentLevel.ALotOfFreedom : risk >= RuleRisk.Broad ? AgentLevel.SomeFreedom : AgentLevel.CantTell,
                };
                if (whole && shellDenied)
                {
                    line = line with { Struck = true, Note = "A deny rule blocks it" };
                }
                else if (whole && mode is "auto" or ClaudePosture.AutoOrManual)
                {
                    line = line with { Note = "Not used while Claude Code is in auto mode; it applies as soon as you leave auto mode" };
                }

                return (Line: line, Whole: whole, Risk: risk);
            })
            .OrderByDescending(r => r.Whole)
            .ThenByDescending(r => r.Risk)
            .ThenBy(r => r.Line.Text, StringComparer.Ordinal)
            .Select(r => r.Line)
            .ToList();
        sections.Add(new PermissionSection($"Runs without asking ({allows.Count})", allows) { EmptyText = "Nothing: it asks first." });
        sections.Add(new PermissionSection("Always asks", [.. Rules(RuleList.Ask).Select(RuleLine)]));
        sections.Add(new PermissionSection("Blocked", [.. Rules(RuleList.Deny).Select(RuleLine)])
        {
            Note = "Deny beats allow: these are blocked even where an allow rule says yes.",
            EmptyText = "None",
        });

        // Tool servers: the user's and managed ones apply everywhere; a folder adds its .mcp.json and local ones.
        var userChain = model.AppliedChain.ToList();
        var servers = model.ManagedServers
            .Concat(model.UserServers)
            .Concat(model.PluginServers.Where(s => !ClaudeScanModel.IsFromDisabledPlugin(s.Source, userChain)))
            .Concat(project is null ? [] : project.McpFileServers.Concat(project.LocalServers))
            .ToList();
        var enableAll = chain.Any(d => d.EnableAllProjectMcpServers?.Value == true);
        var enabled = chain.SelectMany(d => d.EnabledMcpjsonServers).Select(s => s.Value).ToHashSet(StringComparer.Ordinal);
        var disabled = chain.SelectMany(d => d.DisabledMcpjsonServers).Select(s => s.Value).ToHashSet(StringComparer.Ordinal);
        sections.Add(Servers(servers, root, s => disabled.Contains(s.Name) ? false : enableAll || enabled.Contains(s.Name) ? true : null));

        // Plugins turned on: in this folder's files, or (main settings) the user's own.
        var plugins = (project is null ? chain.Where(d => d.Source.Scope is ConfigScope.User or ConfigScope.Managed) : folderDocs)
            .SelectMany(d => d.EnabledPlugins.Select(p => Line(p.Value, d.Source.Path, d.Source.Scope, root)))
            .DistinctBy(l => l.Text, StringComparer.Ordinal)
            .ToList();
        sections.Add(new PermissionSection(project is null ? "Plugins turned on" : "Plugins turned on here", plugins));

        // Programs that start on their own.
        var hooksOff = locks.AllHooksDisabledByManaged || locks.NonManagedHooksDisabled;
        var hooks = (project is null ? chain : folderDocs).SelectMany(d => d.Hooks)
            .Concat(project is null ? model.PluginHooks.Where(h => !ClaudeScanModel.IsFromDisabledPlugin(h.Source, userChain)) : [])
            .Select(h => Line($"{When(h.Event)}: {What(h)}", h.Source.Path, h.Source.Scope, root) with
            {
                Key = h.Key,
                Struck = hooksOff,
                Note = hooksOff ? "Hooks are turned off" : null,
                Tone = AgentLevel.SomeFreedom,
            })
            .ToList();
        sections.Add(new PermissionSection($"Programs that start on their own ({hooks.Count})", hooks));

        var directories = (project is null ? chain : folderDocs).SelectMany(d => d.AdditionalDirectories.Select(a => Line(a.Value, d.Source.Path, d.Source.Scope, root) with { Tone = AgentLevel.SomeFreedom })).ToList();
        sections.Add(new PermissionSection("Extra folders it can work in", directories));

        var helpers = (project is null ? chain : folderDocs).SelectMany(d => d.HelperCommands.Select(h => Line($"{Helper(h.Setting)}: {h.Command}", h.Source.Path, h.Source.Scope, root))).ToList();
        sections.Add(new PermissionSection("Commands it runs for its own setup", helpers));

        return new PermissionPage(AgentKind.ClaudeCode, "Claude Code", root, AgentLevel.CantTell, string.Empty, string.Empty, [.. sections.Where(s => s.Lines.Count > 0 || s.EmptyText is not null)]);
    }

    private static PermissionSection Mode(List<ClaudeSettingsDocument> chain, ClaudeRules.Locks locks, ClaudePosture posture, string? root)
    {
        var mode = posture.EffectiveMode;
        var lines = new List<PermissionLine>();
        var winner = posture.ModeSource is { } at ? chain.FirstOrDefault(d => d.DefaultMode is { } m && m.Location == at) : null;
        lines.Add(new PermissionLine($"Starts in {ModeName(mode)}")
        {
            Source = winner is null ? "Claude Code's built-in start mode" : From(winner.Source.Scope, root),
            FilePath = winner is null ? null : FileOf(winner.Source.Path),
            Tone = AgentLevels.ModeLevel(mode),
        });

        foreach (var doc in chain.Where(d => d.DefaultMode is not null && d != winner))
        {
            var value = doc.DefaultMode!.Value;
            var fromFolder = doc.Source.Scope is ConfigScope.Project or ConfigScope.Local;
            lines.Add(Line($"Asks to start in {ModeName(value)}", doc.Source.Path, doc.Source.Scope, root) with
            {
                Struck = true,
                Note = fromFolder && value is "bypassPermissions" or "auto" ? Ignored
                    : value == "bypassPermissions" && locks.BypassDisabled ? "Bypass mode is locked off"
                    : "A stronger setting wins",
            });
        }

        // F27e: the lock in force, as Claude Code ranks managed sources; a lock in a skipped source isn't "locked off".
        var bypassLock = locks.BypassBy;
        lines.Add(bypassLock is null
            ? new PermissionLine("Bypass mode: can be turned on") { Tone = AgentLevel.SomeFreedom }
            : Line("Bypass mode: locked off", bypassLock.Source.Path, bypassLock.Source.Scope, root) with { Tone = AgentLevel.AsksFirst });

        var autoLock = locks.AutoBy;
        lines.Add(autoLock is null
            ? new PermissionLine("Auto mode: available")
            : Line("Auto mode: turned off", autoLock.Source.Path, autoLock.Source.Scope, root));

        var skip = chain.FirstOrDefault(d => d.SkipDangerousModePermissionPrompt?.Value == true);
        if (skip is not null)
        {
            lines.Add(Line("Bypass mode's warning: skipped", skip.Source.Path, skip.Source.Scope, root) with
            {
                Struck = locks.BypassDisabled,
                Note = locks.BypassDisabled ? "No effect while bypass mode is locked off" : null,
                Tone = locks.BypassDisabled ? AgentLevel.CantTell : AgentLevel.FullControl,
            });
        }

        return new PermissionSection("Starting mode", lines);
    }

    private static PermissionSection Servers(IReadOnlyList<McpServer> servers, string? root, Func<McpServer, bool?>? approved)
    {
        var lines = servers.Select(s =>
        {
            var where = s.Url is not null ? "remote" : "a program on this PC";
            var projectFile = s.Origin == McpOrigin.ProjectFile;
            var started = projectFile ? approved?.Invoke(s) : null;
            var state = s.Disabled || started == false ? "turned off"
                : s.TrustedWithoutPrompt || s.AutoApprovedTools.Count > 0 ? "its tools run without asking"
                : started == true ? "starts without asking"
                : projectFile ? "asks before starting"
                : "asks before using its tools";
            return Line($"{DisplayText.Sanitize(s.Name, 80)} · {where} · {state}", s.Source.Path, s.Source.Scope, root) with
            {
                Struck = s.Disabled || started == false,
                Tone = state is "its tools run without asking" or "starts without asking" ? AgentLevel.SomeFreedom : AgentLevel.CantTell,
            };
        }).ToList();
        return new PermissionSection($"Tool servers ({lines.Count})", lines);
    }

    /// <summary>A masked line with where it comes from.</summary>
    private static PermissionLine Line(string text, string path, ConfigScope? scope, string? root)
    {
        var masked = PermissionText.Mask(text, out var token);
        return new PermissionLine(masked)
        {
            Source = scope is { } s ? From(s, root) : null,
            FilePath = FileOf(path),
            ContainsToken = token,
        };
    }

    private static string From(ConfigScope scope, string? root) => scope switch
    {
        ConfigScope.Managed => "from managed settings",
        ConfigScope.User => "from your main settings",
        ConfigScope.Local => root is null ? "from local settings" : @"from .claude\settings.local.json in this folder",
        ConfigScope.Project => root is null ? "from project settings" : "from this folder's own settings",
        ConfigScope.Plugin => "from a plugin",
        _ => "from its settings",
    };

    /// <summary>Only a real file gets "Open file"; registry policy and the like do not.</summary>
    private static string? FileOf(string path) =>
        Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal) ? path : null;

    private static string ModeName(string mode) => mode switch
    {
        "default" => "Manual mode (asks first)",
        "auto" => "auto mode",
        ClaudePosture.AutoOrManual => "auto mode on recent versions",
        "acceptEdits" => "accept-edits mode (changes files without asking)",
        "plan" => "plan mode",
        "dontAsk" => "don't-ask mode (only what is allowed)",
        "bypassPermissions" => "bypass mode (never asks)",
        _ => DisplayText.Sanitize(mode, 40),
    };

    /// <summary>A hook's event in plain words.</summary>
    internal static string When(string hookEvent) => hookEvent switch
    {
        "SessionStart" => "When a session starts",
        "SessionEnd" => "When a session ends",
        "Setup" => "When Claude Code sets up",
        "PreToolUse" => "Before each tool runs",
        "PostToolUse" => "After each tool runs",
        "UserPromptSubmit" => "When you send a message",
        "Stop" => "When Claude finishes answering",
        "SubagentStop" => "When a sub-agent finishes",
        "Notification" => "When Claude sends a notification",
        "PreCompact" => "Before the conversation is shortened",
        "PermissionRequest" => "When Claude asks for permission",
        _ => $"On {DisplayText.Sanitize(hookEvent, 40)}",
    };

    private static string What(HookHandler hook) => hook.Type switch
    {
        "command" => $"runs {hook.Command}",
        "http" => hook.Url is { } url && Uri.TryCreate(url, UriKind.Absolute, out var uri) ? $"sends data to {uri.Host}" : "sends data to a web address",
        _ when hook.McpServer is not null => $"uses the tool server {hook.McpServer}",
        _ when hook.HasPrompt => "asks a model to check",
        _ => DisplayText.Sanitize(hook.Type, 40),
    };

    private static string Helper(string setting) => setting switch
    {
        "apiKeyHelper" => "Gets an API key",
        "awsAuthRefresh" or "awsCredentialExport" => "Signs in to AWS",
        "otelHeadersHelper" => "Sets up usage reporting",
        "statusLine" => "Draws the status line",
        _ => DisplayText.Sanitize(setting, 40),
    };
}

/// <summary>
/// Masks a line before it is shown (F8.3). The secret detector's patterns go first; then anything that looks
/// like a credential by its shape: an Authorization or API-key header value, a bearer token, a password in a
/// URL, or a token=, key=, secret=, password= value, or a --token argument. Every value becomes "••••".
/// </summary>
public static partial class PermissionText
{
    private const string Hidden = "••••";

    private static readonly Memory.ResettableLazy<SecretDetector> Detector = Memory.RuleCaches.Lazy(() => new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()));

    public static string Mask(string text, out bool masked)
    {
        ArgumentNullException.ThrowIfNull(text);
        try
        {
            return MaskCore(text, out masked);
        }
        catch (RegexMatchTimeoutException)
        {
            // The exception carries the input, so it is not let out; the whole line is hidden instead.
            masked = true;
            return Hidden;
        }
    }

    private static string MaskCore(string text, out bool masked)
    {
        // F22b (found by fuzzing): masking runs on a wider window than is shown, and the cut to 4,000 comes last. Cut
        // first, a key across the cut (escaped control characters make the text longer) lost its end and was not found.
        var clean = DisplayText.Sanitize(text, 8000);
        var redacted = Detector.Value.Redact(clean);
        var shaped = HeaderValue().Replace(redacted, m => m.Groups["head"].Value + Hidden);
        shaped = Bearer().Replace(shaped, m => m.Groups["head"].Value + Hidden);
        shaped = UrlPassword().Replace(shaped, m => m.Groups["head"].Value + Hidden + "@");
        shaped = Assignment().Replace(shaped, m => m.Groups["head"].Value + Hidden);
        shaped = Argument().Replace(shaped, m => m.Groups["head"].Value + Hidden);
        // Text masked earlier (the settings parser masks rule commands) still says it held a token.
        masked = !string.Equals(shaped, clean, StringComparison.Ordinal) || shaped.Contains(Hidden, StringComparison.Ordinal) || MaskedForm().IsMatch(shaped);
        return DisplayText.Sanitize(shaped, 4000);
    }

    /// <summary>The masker's own form for a known key: its prefix, an ellipsis, then the last four.</summary>
    [GeneratedRegex(@"(?:sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abp]-|xapp-|AIza|AKIA|ASIA|hf_|npm_|pypi-|r8_|gsk_|pplx-)[A-Za-z0-9_-]*…", RegexOptions.CultureInvariant, 100)]
    private static partial Regex MaskedForm();

    /// <summary>Authorization: Bearer x / AccessKey: x / X-Api-Key: x / api-key: x, up to the closing quote.</summary>
    [GeneratedRegex(@"(?<head>(?i:authorization|access[-_]?key|x-api-key|api[-_]?key|x-auth-token|private-token|cookie)\s*:\s*(?:(?i:bearer|basic|token)\s+)?)[^\s""'\\]+", RegexOptions.CultureInvariant, 100)]
    private static partial Regex HeaderValue();

    [GeneratedRegex(@"(?<head>(?i:bearer)\s+)(?!••••)[A-Za-z0-9._~+/=-]{8,}", RegexOptions.CultureInvariant, 100)]
    private static partial Regex Bearer();

    [GeneratedRegex(@"(?<head>[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@""']+:)[^\s@/""']+@", RegexOptions.CultureInvariant, 100)]
    private static partial Regex UrlPassword();

    /// <summary>
    /// NAME=value where the name says it is secret (TOKEN, KEY, SECRET, PASSWORD, PASSWD, PWD, AUTH) and the value
    /// is long enough to be one: "tokens=5" in a for /f loop is not a token.
    /// </summary>
    [GeneratedRegex(@"(?<head>\b[A-Za-z0-9_]*(?i:token|secret|passw(?:or)?d|pwd|api[-_]?key|access[-_]?key|private[-_]?key|auth)[A-Za-z0-9_]*\s*=\s*[""']?)(?!••••)(?![0-9]{1,5}\b)[^\s""'&;)\\]{6,}", RegexOptions.CultureInvariant, 100)]
    private static partial Regex Assignment();

    /// <summary>--token x, --password x, --value x style arguments after a secret-looking flag. A plain placeholder ("REPLACE_WITH_...", "<key>") stays readable.</summary>
    [GeneratedRegex(@"(?<head>--?(?i:token|password|passwd|secret|client-secret|secret-value|value|api-key|apikey|key|auth)[= ]+[""']?)(?!••••)(?!(?i:replace|your[_-]|<|x{4}|placeholder|changeme|example))[^\s""')]+", RegexOptions.CultureInvariant, 100)]
    private static partial Regex Argument();
}
