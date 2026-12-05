using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Projects;

namespace Ravionix.AIGuard.Core.Views;

/// <summary>How much an agent can do without asking, from green to red. <see cref="CantTell"/> is never shown as green.</summary>
public enum AgentLevel
{
    /// <summary>Grey: its permissions are kept where the scan cannot read them.</summary>
    CantTell = 0,

    /// <summary>Green.</summary>
    AsksFirst = 1,

    /// <summary>Yellow: acts on its own inside limits (a project folder, read-only commands, file edits).</summary>
    SomeFreedom = 2,

    /// <summary>Orange: acts on its own broadly, with checks (auto mode, wide allow rules, no sandbox).</summary>
    ALotOfFreedom = 3,

    /// <summary>Red: can run anything without asking.</summary>
    FullControl = 4,
}

/// <summary>A short fact on a card ("Bypass mode: locked off"). The tone colours it; <see cref="AgentLevel.CantTell"/> is neutral.</summary>
public sealed record AgentChip(string Text, AgentLevel Tone);

/// <summary>
/// One agent on the Agents tab: its level, one plain sentence of why, a few chips, an optional note, and the
/// rule id of an existing one-click fix that lowers the level, if there is one. Every word is fixed text or a
/// count; nothing is copied from a file except the version the scan already sanitised.
/// </summary>
public sealed record AgentCard(AgentKind Agent, string Name, string Kind, AgentLevel Level, string Why, IReadOnlyList<AgentChip> Chips)
{
    public string LevelText => NotInstalled ? AgentLevels.NotInstalledLabel : AgentLevels.Label(Level);

    /// <summary>Where the program is, or that only settings are left (F8). Null when the scan did not look.</summary>
    public AgentInstall? Install { get; init; }

    /// <summary>Only old settings are left: a grey card that is not counted as an agent on this PC (F8).</summary>
    public bool NotInstalled => Install?.State == InstallState.SettingsOnly;

    /// <summary>"Installed at C:\...\claude.exe · v2.1.304", or "Not installed. Only old settings left at ...".</summary>
    public string InstallText => Install switch
    {
        { State: InstallState.SettingsOnly } i => $"Not installed. Only old settings left at {i.Path}",
        { State: InstallState.Installed } i => string.Join(" · ", new[]
        {
            i.Path is null ? "Installed" : $"Installed at {i.Path}",
            i.Version is null ? null : $"v{i.Version}",
            i.Detail,
        }.Where(t => t is not null)),
        _ => string.Empty,
    };

    public string? Note { get; init; }

    /// <summary>"CC-MODE-BYPASS" or "CC-SKIP-DANGER-PROMPT" when that finding is what makes the card red.</summary>
    public string? FixRuleId { get; init; }

    /// <summary>
    /// Claude Code only (F7.1): the hardening profile would add something (bypass not locked off, or SSH keys,
    /// AWS and .env not all denied), so the card can offer it as "Make it safer" whatever its colour.
    /// </summary>
    public bool CanHarden { get; init; }

    /// <summary>The folders it is set up in, worst first (F8 step 2).</summary>
    public IReadOnlyList<AgentFolder> Folders { get; init; } = [];

    /// <summary>The level from the main settings alone. <see cref="Level"/> is the worst of this and every folder.</summary>
    public AgentLevel MainLevel { get; init; }

    /// <summary>"Orange because of E:\AI-PROJECTS\ShopFront" when a folder is what sets the card's colour.</summary>
    public string? WorstBecause { get; init; }

    /// <summary>
    /// F14 calm list card: one short sentence. Null means the first sentence of <see cref="Why"/>; the rest is shown in
    /// the agent's details.
    /// </summary>
    public string? Brief { get; init; }

    /// <summary>F14: at most two chips for the list card, the ones that need attention first. Null means pick them from <see cref="Chips"/>.</summary>
    public IReadOnlyList<AgentChip>? ListChips { get; init; }
}

/// <summary>
/// One folder an agent is set up in (F8 step 2), with the level the agent really has when it is started there:
/// the main settings and the folder's own, as the agent combines them. <see cref="Why"/> says what the folder
/// itself does, or that it changes nothing. Every word is fixed text, a count, or a short command name that
/// passed a strict check; nothing else is copied from a file.
/// </summary>
public sealed record AgentFolder(string Path, AgentLevel Level, string Why)
{
    public string LevelText => AgentLevels.Label(Level);

    /// <summary>The folder this one is a backup or copy of, when that is plain (<see cref="ProjectFinder"/>).</summary>
    public string? CopyOf { get; init; }

    /// <summary>Something in the folder itself sets or changes the level, not only the main settings.</summary>
    public bool SetsItsOwn { get; init; }

    /// <summary>The level of what the folder itself does; the list puts the folders that add the most first.</summary>
    public AgentLevel OwnLevel { get; init; }

    /// <summary>
    /// F8.2a: the row's pill is what the folder adds, not what it carries over from the main settings, so a
    /// folder that adds nothing is not painted with the main settings' colour.
    /// </summary>
    public string PillText => PillOverride ?? (SetsItsOwn ? AgentLevels.Label(OwnLevel) : AgentLevels.NothingExtraLabel);

    /// <summary>F12: the pill's own words, for rows that are not an agent's level ("Open to every account").</summary>
    public string? PillOverride { get; init; }

    /// <summary>The pill's colour: what the folder adds, or neutral.</summary>
    public AgentLevel PillLevel => SetsItsOwn ? OwnLevel : AgentLevel.CantTell;

    /// <summary>Backups and copies of this folder with the same settings (F8.2a), listed under it rather than as rows.</summary>
    public IReadOnlyList<string> Copies { get; init; } = [];
}

/// <summary>The cards, most freedom first and "Can't tell" last, and the supported agents that were not found.</summary>
public sealed record AgentLevelsView(IReadOnlyList<AgentCard> Cards, IReadOnlyList<string> NotFound)
{
    /// <summary>"Other AI tools found, not checked yet" (F8 step 3).</summary>
    public IReadOnlyList<OtherAiTool> OtherTools { get; init; } = [];

    public string NotFoundText => NotFound.Count == 0 ? string.Empty : $"Not found on this PC: {string.Join(", ", NotFound)}.";
}

/// <summary>
/// F7: the agent permission levels, built from what the scan already read; nothing is read here. The level is
/// set by the riskiest thing an agent can do. Rules (agreed with the Advisor, 2026-10-19, from the docs cited in
/// docs/design-note.md §23): Claude Code's auto mode is orange, not red, since a classifier still reviews each
/// action and ask and deny rules still hold (https://code.claude.com/docs/en/permission-modes); bypass mode, or
/// a bypass warning that is skipped and not locked off, is red. Edits confined to a sandbox or project are
/// yellow (Codex workspace-write). VS Code is never green by default, because it runs read-only commands on its
/// own (https://code.visualstudio.com/docs/agents/run/approvals). Cursor and Claude Desktop keep their modes in
/// the app, so they are grey unless a file says more. Gemini's unblocked YOLO flag is a note, not a level.
/// </summary>
public static partial class AgentLevels
{
    private static readonly (AgentKind Agent, string Name, string Kind)[] Supported =
    [
        (AgentKind.ClaudeCode, "Claude Code", "Command-line agent"),
        (AgentKind.ClaudeDesktop, "Claude Desktop", "Chat app"),
        (AgentKind.Cursor, "Cursor", "Code editor"),
        (AgentKind.VsCodeCopilot, "VS Code + Copilot", "Code editor"),
        (AgentKind.CopilotCli, "Copilot CLI", "Command-line agent"),
        (AgentKind.Codex, "Codex", "Command-line agent"),
        (AgentKind.GeminiCli, "Gemini CLI", "Command-line agent"),
        (AgentKind.Windsurf, "Windsurf / Devin Desktop", "Code editor"),
        (AgentKind.Cline, "Cline", "Editor extension"),
        (AgentKind.RooCode, "Roo Code", "Editor extension"),
        (AgentKind.Continue, "Continue", "Editor extension"),
        (AgentKind.OpenClaw, "OpenClaw", "AI you can message"),
        (AgentKind.LmStudio, "LM Studio", "Local AI app"),
        (AgentKind.JetBrains, "JetBrains AI", "Code editor"),
    ];

    /// <summary>Read deny rules that block the key files the hardening profile protects.</summary>
    private static readonly string[] KeyFiles = [".ssh", ".aws", ".env"];

    /// <summary>The one-click fixes (A1, A2) that take Claude Code out of red.</summary>
    private static readonly string[] RedFixes = ["CC-MODE-BYPASS", "CC-SKIP-DANGER-PROMPT"];

    /// <summary>The legend, in the order the window shows it.</summary>
    public static IReadOnlyList<AgentLevel> Legend { get; } = [AgentLevel.AsksFirst, AgentLevel.SomeFreedom, AgentLevel.ALotOfFreedom, AgentLevel.FullControl, AgentLevel.CantTell];

    /// <summary>The level text of a card whose program is gone and only settings are left (F8).</summary>
    /// <summary>F14: "Anyone in the WhatsApp groups it's in can message it (2 groups set up)" as "Anyone in 2 WhatsApp groups can message it".</summary>
    internal static string ShortReach(string reach)
    {
        var match = System.Text.RegularExpressions.Regex.Match(reach, @"^Anyone in the (?<name>.+) groups it's in can message it \((?<n>\d+) groups? set up\)$",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        return match.Success
            ? $"Anyone in {match.Groups["n"].Value} {match.Groups["name"].Value} group{(match.Groups["n"].Value == "1" ? string.Empty : "s")} can message it"
            : reach.Replace(" groups it's in ", " groups ", StringComparison.Ordinal);
    }

    public const string NotInstalledLabel = "Not installed";

    /// <summary>A folder row's pill when the folder adds nothing to the main settings (F8.2a).</summary>
    public const string NothingExtraLabel = "Nothing extra";

    public static string Label(AgentLevel level) => level switch
    {
        AgentLevel.AsksFirst => "Asks first",
        AgentLevel.SomeFreedom => "Some freedom",
        AgentLevel.ALotOfFreedom => "A lot of freedom",
        AgentLevel.FullControl => "Full control",
        _ => "Can't tell",
    };

    public static AgentLevelsView Build(MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var cards = new List<AgentCard>();
        var notFound = new List<string>();
        var account = result.Account is { } facts ? Account.AccountRules.Card(facts) : null;
        var scanned = result.ClaudeCode.Model.Projects.Select(p => p.Root).ToList();
        foreach (var (agent, name, kind) in Supported)
        {
            var report = result.Agents.FirstOrDefault(a => a.Agent == agent);

            // F8 step 2: the card's own level comes from the main settings; each folder gets its own row.
            var main = report is null ? null : MainOnly(report);

            // F8: with the install check, the state decides; without it (results built by hand), what was found does.
            var install = result.Installs.FirstOrDefault(i => i.Agent == agent);
            var installed = install?.State == InstallState.Installed;
            var card = install?.State switch
            {
                InstallState.NotFound => null,
                InstallState.SettingsOnly => NotInstalledCard(agent, name, kind),
                _ when agent == AgentKind.ClaudeCode => Claude(result.ClaudeCode, name, kind, installed),
                _ => report is not null && (installed || report.Detected || report.Servers.Count > 0 || report.Findings.Count > 0) ? Other(main!, name, kind) : null,
            };
            if (card is null)
            {
                notFound.Add(name);
                continue;
            }

            // The version moves to the install line when there is one.
            card = install is null ? card : card with { Install = install, Kind = kind };
            var folders = agent == AgentKind.ClaudeCode
                ? ClaudeFolders(result.ClaudeCode).ToList()
                : report is null ? [] : OtherFolders(report, main!, name, kind, scanned).ToList();
            cards.Add(WithFolders(card, folders, result.ProjectSearch.CopyOf));
        }

        // F8 step 3: the tools on the catch-all list that were not found join the footer.
        notFound.AddRange(OtherAiTools.Names.Where(n => !result.OtherTools.Any(t => t.Name == n)));

        // Most freedom first; "Can't tell" next, then agents with only old settings left. Ties keep the order above.
        // F12: the Windows account first, above every agent: it decides what any of them can do once a command runs.
        return new AgentLevelsView([.. account is null ? [] : new[] { account }, .. cards.OrderBy(c => c.NotInstalled ? 6 : c.Level == AgentLevel.CantTell ? 5 : 4 - (int)c.Level)], notFound)
        {
            OtherTools = result.OtherTools,
        };
    }

    /// <summary>
    /// The folder rows on a card, worst first, copies after their originals; and the card's level becomes the
    /// worst of its main settings and every folder, saying which folder when one sets it. A program that is not
    /// installed applies nothing anywhere, so its folders get no level.
    /// </summary>
    private static AgentCard WithFolders(AgentCard card, List<AgentFolder> folders, IReadOnlyDictionary<string, string> copies)
    {
        folders = [.. folders
            .Select(f => card.NotInstalled ? f with { Level = AgentLevel.CantTell, Why = "Not installed, so nothing here applies.", SetsItsOwn = false } : f)
            .Select(f => copies.TryGetValue(f.Path, out var original) ? f with { CopyOf = original } : f)];

        // F8.2a: a copy is listed under its original, not as a row of its own. A copy whose original is not on
        // this card stays a row, marked as a copy.
        var originals = folders.Where(f => f.CopyOf is null).Select(f => f.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var copiesOf = folders.Where(f => f.CopyOf is not null && originals.Contains(f.CopyOf))
            .GroupBy(f => f.CopyOf!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<string>)[.. g.Select(f => f.Path).Order(StringComparer.OrdinalIgnoreCase)], StringComparer.OrdinalIgnoreCase);
        folders = [.. folders
            .Where(f => f.CopyOf is null || !originals.Contains(f.CopyOf))
            .Select(f => copiesOf.TryGetValue(f.Path, out var list) ? f with { Copies = list } : f)
            .OrderByDescending(f => f.SetsItsOwn ? (int)f.OwnLevel : -1)
            .ThenBy(f => f.CopyOf is not null)
            .ThenBy(f => ProjectFinder.LooksLikeBackup(f.Path))
            .ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase)];

        var worst = folders.Count == 0 || card.NotInstalled ? card.Level : (AgentLevel)Math.Max((int)card.Level, (int)folders.Max(f => f.Level));
        var because = worst > card.Level ? folders.First(f => f.Level == worst) : null;
        return card with
        {
            Folders = folders,
            MainLevel = card.Level,
            Level = worst,
            WorstBecause = because is null ? null : $"{Colour(worst)} because of {because.Path}",
        };
    }

    private static string Colour(AgentLevel level) => level switch
    {
        AgentLevel.AsksFirst => "Green",
        AgentLevel.SomeFreedom => "Yellow",
        AgentLevel.ALotOfFreedom => "Orange",
        AgentLevel.FullControl => "Red",
        _ => "Grey",
    };

    /// <summary>A report without anything a project folder brought, for the card's main level.</summary>
    private static AgentReport MainOnly(AgentReport report) => report with
    {
        Findings = [.. report.Findings.Where(f => f.Project is null)],
        Servers = [.. report.Servers.Where(s => s.Source.Project is null)],
    };

    /// <summary>Plain-text ends that the folder list does not need, since every row is a project folder.</summary>
    private const string ProjectSuffix = " A project's own settings do this.";

    /// <summary>
    /// The other agents' folders: those where a finding, a tool server or an agent-specific settings file was
    /// found. Each folder's level is the card's own logic run over the main settings plus that folder's.
    /// </summary>
    private static IEnumerable<AgentFolder> OtherFolders(AgentReport report, AgentReport main, string name, string kind, IReadOnlyList<string> scanned)
    {
        var roots = report.Findings.Select(f => f.Project)
            .Concat(report.Servers.Select(s => s.Source.Project))
            .Concat(report.Agent == AgentKind.VsCodeCopilot ? [] : report.Evidence.Select(e => scanned.FirstOrDefault(root => e.Path.StartsWith(Path.TrimEndingDirectorySeparator(root) + "\\.", StringComparison.OrdinalIgnoreCase))))
            .OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (roots.Count == 0)
        {
            yield break;
        }

        var mainCard = Other(main, name, kind);
        foreach (var root in roots)
        {
            var here = report with
            {
                Findings = [.. main.Findings, .. report.Findings.Where(f => string.Equals(f.Project, root, StringComparison.OrdinalIgnoreCase))],
                Servers = [.. main.Servers, .. report.Servers.Where(s => string.Equals(s.Source.Project, root, StringComparison.OrdinalIgnoreCase))],
            };
            var card = Other(here, name, kind);
            var own = card.Level != mainCard.Level || !string.Equals(card.Why, mainCard.Why, StringComparison.Ordinal);
            var servers = report.Servers.Count(s => string.Equals(s.Source.Project, root, StringComparison.OrdinalIgnoreCase) && !s.Disabled);
            var why = own
                ? card.Why.Replace(ProjectSuffix, string.Empty, StringComparison.Ordinal)
                : servers switch
                {
                    0 => "Nothing here changes its main settings.",
                    1 => "Has a tool server here, and asks before using its tools.",
                    _ => $"Has {servers} tool servers here, and asks before using their tools.",
                };
            yield return new AgentFolder(root, card.Level, why) { SetsItsOwn = own, OwnLevel = own ? card.Level : AgentLevel.CantTell };
        }
    }

    /// <summary>Claude Code's folders: any with project settings, local settings or a .mcp.json.</summary>
    private static IEnumerable<AgentFolder> ClaudeFolders(ClaudeScanResult scan) =>
        scan.Model.Projects
            .Where(p => p.Local is not null || (!p.IsUserHome && (p.Shared is not null || p.McpFileServers.Count > 0)))
            .Select(p => ClaudeFolder(scan, p));

    /// <summary>Whole-shell rules: "can run any command".</summary>
    private static readonly HashSet<string> WholeShell = new(StringComparer.Ordinal) { "Bash", "Bash(*)", "Bash(:*)", "PowerShell", "PowerShell(*)" };

    /// <summary>
    /// What Claude Code really does when started in this folder (F8 step 2), from
    /// https://code.claude.com/docs/en/permission-modes and /permissions (checked 2026-10-19): the mode from the
    /// strongest file that sets one, except that bypassPermissions and auto from the folder's own files do not take
    /// effect (<see cref="ClaudePosture"/>); allow rules add up across files and a deny beats an allow. Only a rule
    /// for the whole shell counts as "any command"; narrower allows are yellow at most, whatever the command.
    /// </summary>
    private static AgentFolder ClaudeFolder(ClaudeScanResult scan, ClaudeProjectModel project)
    {
        var model = scan.Model;
        var posture = ClaudePosture.For(model, project);
        var folderDocs = project.Documents.ToList();
        var chain = model.AppliedManaged
            .Concat(model.UserPolicyApplied ? [model.UserPolicy!] : [])
            .Concat(folderDocs)
            .Concat(model.User is null ? [] : [model.User])
            .ToList();
        var locks = ClaudeRules.Locks.From(model, chain);
        var mode = posture.EffectiveMode;
        var reasons = new FolderReasons();

        // The mode: set here, asked for here and ignored, or carried over from the main settings.
        var asked = folderDocs.Select(d => d.DefaultMode?.Value).FirstOrDefault(m => m is not null);
        var (modeLevel, modeWhy) = ModeReason(mode);
        string? ignored = null;
        switch (asked)
        {
            case null:
                reasons.Inherited(modeLevel, modeWhy);
                break;
            case "bypassPermissions" when mode != "bypassPermissions":
                ignored = "Asks for bypass mode, but Claude Code ignores it here.";
                reasons.Here(modeLevel, ignored);
                break;
            case "bypassPermissions":
                reasons.Here(AgentLevel.FullControl, "Starts in bypass mode here, so it never asks.");
                break;
            case "auto":
                ignored = "Asks for auto mode, but Claude Code ignores it here.";
                reasons.Here(modeLevel, ignored);
                break;
            default:
                reasons.Here(modeLevel, mode switch
                {
                    "acceptEdits" => "Changes files without asking here.",
                    "plan" => "Plans first here and asks before changing anything.",
                    "dontAsk" => "Does only what its allow rules permit here.",
                    _ => "Asks first here, whatever the main settings say.",
                });
                break;
        }

        // The main settings' allow rules and skipped bypass warning reach every folder.
        var rules = chain.Where(d => !locks.ManagedRulesOnly || d.Source.Scope == ConfigScope.Managed).SelectMany(d => d.Rules).ToList();
        var mainWidest = rules.Where(r => r.List == RuleList.Allow && r.Source.Scope is not (ConfigScope.Project or ConfigScope.Local))
            .Select(r => PermissionRuleClassifier.Classify(r.Text).Risk).DefaultIfEmpty(RuleRisk.None).Max();
        if (mainWidest >= RuleRisk.Broad)
        {
            reasons.Inherited(mainWidest == RuleRisk.Dangerous ? AgentLevel.ALotOfFreedom : AgentLevel.SomeFreedom, "The main settings' allow rules let some actions through without asking.");
        }

        var skip = chain.Select(d => d.SkipDangerousModePermissionPrompt).FirstOrDefault(s => s is not null);
        if (!locks.BypassDisabled && skip is { Value: true })
        {
            var text = "Can switch to bypass mode without its warning, and bypass mode never asks.";
            if (skip.Source.Scope is ConfigScope.Project or ConfigScope.Local)
            {
                reasons.Here(AgentLevel.FullControl, text);
            }
            else
            {
                reasons.Inherited(AgentLevel.FullControl, text);
            }
        }

        // The folder's own allow rules. "Yes, and don't ask again" writes them to settings.local.json.
        var shellDenied = rules.Any(r => r.List == RuleList.Deny && WholeShell.Contains(r.Text.Trim()));
        var allows = locks.ManagedRulesOnly ? [] : folderDocs.SelectMany(d => d.Rules).Where(r => r.List == RuleList.Allow).ToList();
        string Clicked(IEnumerable<PermissionRule> used) => used.Any(r => r.Source.Scope == ConfigScope.Local) ? " You allowed these when Claude asked." : string.Empty;

        // Auto mode drops a whole-shell allow until you leave auto mode (permission-modes, "How the classifier evaluates actions").
        var whole = allows.Where(r => WholeShell.Contains(r.Text.Trim()) && !shellDenied).ToList();
        if (whole.Count > 0)
        {
            var when = mode is "auto" or ClaudePosture.AutoOrManual ? " once you leave auto mode" : string.Empty;
            reasons.Here(AgentLevel.ALotOfFreedom, $"Can run any command without asking{when} (you allowed {whole[0].Text.Trim()}).{Clicked(whole)}");
        }

        var commands = allows.Where(r => Tool(r.Text) is "Bash" or "PowerShell" && !WholeShell.Contains(r.Text.Trim())).ToList();
        if (commands.Count > 0 && !shellDenied)
        {
            var like = commands.Select(r => Shown(r.Text)).FirstOrDefault(s => s is not null);
            var count = commands.Count == 1 ? "1 specific command" : $"{commands.Count} specific commands";
            reasons.Here(AgentLevel.SomeFreedom, $"Allows {count}{(like is null ? string.Empty : $" like {like}")}.{Clicked(commands)}");
        }

        var other = allows.Where(r => Tool(r.Text) is not ("Bash" or "PowerShell") && PermissionRuleClassifier.Classify(r.Text).Risk >= RuleRisk.Broad).ToList();
        if (other.Count > 0)
        {
            var tool = Tool(other[0].Text);
            reasons.Here(AgentLevel.SomeFreedom, tool switch
            {
                "Edit" or "Write" or "MultiEdit" or "NotebookEdit" => $"Can change files without asking (you allowed {tool}).{Clicked(other)}",
                "WebFetch" => $"Can fetch web pages without asking.{Clicked(other)}",
                _ => $"Lets some tools run without asking.{Clicked(other)}",
            });
        }

        // What the folder's files make Claude Code do by itself.
        foreach (var finding in scan.Findings.Where(f => string.Equals(f.Project, project.Root, StringComparison.OrdinalIgnoreCase)))
        {
            if (FolderFinding(finding) is { } reason)
            {
                reasons.Here(reason.Level, reason.Why);
            }
        }

        var servers = project.McpFileServers.Count;
        if (servers > 0)
        {
            reasons.Here(AgentLevel.AsksFirst, servers == 1 ? "Has a tool server, and asks before turning it on." : $"Has {servers} tool servers, and asks before turning them on.");
        }

        return new AgentFolder(project.Root, reasons.Level, reasons.Why(ignored)) { SetsItsOwn = reasons.HasHere, OwnLevel = reasons.HereLevel };
    }

    /// <summary>What a finding about the folder's own files adds, in plain words.</summary>
    private static (AgentLevel Level, string Why)? FolderFinding(Finding finding) => finding.RuleId switch
    {
        "CC-HOOK-DOWNLOAD-EXEC" => (AgentLevel.ALotOfFreedom, "Downloads and runs a program on its own when Claude Code works here."),
        "CC-HOOK-PROJECT" or "CC-HOOK-SESSIONSTART-PROJECT" or "CC-HOOK-HTTP" => (AgentLevel.SomeFreedom, "Starts programs on its own when Claude Code works here."),
        "CC-MCP-ENABLEALL-PROJECT" => (AgentLevel.SomeFreedom, "Turns on every tool server here without asking."),
        "CC-MCP-PROJECT-AUTO" => (AgentLevel.SomeFreedom, "Starts this folder's tool servers without asking."),
        "CC-ADDDIR-PROJECT" => finding.Severity == Severity.High
            ? (AgentLevel.ALotOfFreedom, "Can reach a whole drive or your key files from here.")
            : (AgentLevel.SomeFreedom, "Can also work in folders outside this one."),
        "CC-HELPER-PROJECT" or "CC-HELPER-DOWNLOAD-EXEC" => (AgentLevel.SomeFreedom, "Runs a command of its own when Claude Code starts here."),
        "CC-PLUGIN-ENABLED-PROJECT" => (AgentLevel.SomeFreedom, "Turns on plugins here."),
        _ => null,
    };

    /// <summary>
    /// A command rule shown safely: a whole-shell rule as written, otherwise only its first one or two words,
    /// and only when they are plain lower-case command names ("npm install"), so no value from a file (such
    /// as a token in a command line) can reach the card.
    /// </summary>
    internal static string? Shown(string rule)
    {
        var text = rule.Trim();
        if (WholeShell.Contains(text))
        {
            return text;
        }

        var open = text.IndexOf('(', StringComparison.Ordinal);
        if (open < 0 || !text.EndsWith(')'))
        {
            return null;
        }

        var words = text[(open + 1)..^1].Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(w => w.TrimEnd('*').TrimEnd(':')).ToList();
        if (words.Count == 0 || !CommandWord().IsMatch(words[0]))
        {
            return null;
        }

        return words.Count > 1 && SecondWord().IsMatch(words[1]) ? $"{words[0]} {words[1]}" : words[0];
    }

    [System.Text.RegularExpressions.GeneratedRegex("^[a-z][a-z0-9._-]{0,19}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex CommandWord();

    [System.Text.RegularExpressions.GeneratedRegex("^[a-z][a-z-]{0,19}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex SecondWord();

    /// <summary>
    /// A folder's reasons: what the folder itself does, and what it carries over from the main settings. The
    /// level is the highest of all. The why names the folder's own highest reason, after the note that it asks
    /// for a mode Claude Code ignores; if only the main settings matter, it says so.
    /// </summary>
    private sealed class FolderReasons
    {
        private readonly List<(AgentLevel Level, string Why)> _here = [];
        private readonly List<(AgentLevel Level, string Why)> _inherited = [];

        public void Here(AgentLevel level, string why) => _here.Add((level, why));

        public void Inherited(AgentLevel level, string why) => _inherited.Add((level, why));

        public bool HasHere => _here.Count > 0;

        public AgentLevel HereLevel => _here.Select(r => r.Level).DefaultIfEmpty(AgentLevel.CantTell).Max();

        public AgentLevel Level => _here.Concat(_inherited).Select(r => r.Level).DefaultIfEmpty(AgentLevel.CantTell).Max();

        public string Why(string? ignored)
        {
            var top = _here.Where(r => r.Why != ignored).OrderByDescending(r => r.Level).Select(r => r.Why).FirstOrDefault();
            var own = string.Join(" ", new[] { ignored, top }.Where(t => t is not null));
            if (own.Length == 0)
            {
                return "Nothing here changes your main settings.";
            }

            if (HereLevel >= Level)
            {
                return own;
            }

            // What the main settings give everywhere, said once: usually the start mode.
            var carried = _inherited.Where(r => r.Level == Level).Select(r => r.Why).First();
            return carried.StartsWith("Starts in auto mode", StringComparison.Ordinal)
                ? $"{own} Plus your main auto mode."
                : $"{own} Plus your main settings, which give it more freedom everywhere.";
        }
    }

    /// <summary>A rule for the whole shell: "can run any command" (F8.3 shares it with the permissions page).</summary>
    internal static bool IsWholeShell(string rule) => WholeShell.Contains(rule.Trim());

    /// <summary>The level of a start mode.</summary>
    internal static AgentLevel ModeLevel(string mode) => ModeReason(mode).Level;

    /// <summary>The level and the plain why of a start mode.</summary>
    private static (AgentLevel Level, string Why) ModeReason(string mode) => mode switch
    {
        "bypassPermissions" => (AgentLevel.FullControl, "Starts in bypass mode, so it never asks before running commands or changing files."),
        "auto" => (AgentLevel.ALotOfFreedom, "Starts in auto mode, so it acts on its own with safety checks."),
        ClaudePosture.AutoOrManual => (AgentLevel.ALotOfFreedom, "Starts in auto mode on recent versions, so it may act on its own with safety checks."),
        "acceptEdits" => (AgentLevel.SomeFreedom, "Changes files without asking. Asks before running commands."),
        "dontAsk" => (AgentLevel.AsksFirst, "Does only what its allow rules permit and refuses the rest."),
        "plan" => (AgentLevel.AsksFirst, "Plans first and asks before changing anything."),
        _ => (AgentLevel.AsksFirst, "Asks before running commands or changing files."),
    };

    /// <summary>A program that is gone: its settings do nothing until it is installed again, so there is no level to give.</summary>
    private static AgentCard NotInstalledCard(AgentKind agent, string name, string kind) =>
        new(agent, name, kind, AgentLevel.CantTell, "The program isn't on this PC, so these settings do nothing unless it's installed again.", []);

    /// <summary>The candidate reasons; the highest level wins, and the first reason given at that level.</summary>
    private sealed class Reasons(AgentLevel level, string why)
    {
        private readonly List<(AgentLevel Level, string Why)> _all = [(level, why)];

        public void Add(AgentLevel level, string why) => _all.Add((level, why));

        /// <summary>A reason from a finding; a project's own settings are named as such.</summary>
        public void Add(AgentLevel level, string why, Finding finding) =>
            _all.Add((level, finding.Scope == ConfigScope.Project ? why + " A project's own settings do this." : why));

        public AgentLevel Level => _all.Max(r => r.Level);

        public string Why => _all.First(r => r.Level == Level).Why;
    }

    private static AgentCard? Claude(ClaudeScanResult scan, string name, string kind, bool installed)
    {
        var model = scan.Model;
        if (!(installed || model.Installation.Installed || model.User is not null || model.Inventory.Count > 0 || model.UserServers.Count > 0))
        {
            return null;
        }

        var chain = model.AppliedChain.ToList();
        var locks = ClaudeRules.Locks.From(model, chain);
        var posture = ClaudePosture.For(model, null);
        var mode = posture.EffectiveMode;
        var rules = chain.Where(d => !locks.ManagedRulesOnly || d.Source.Scope == ConfigScope.Managed).SelectMany(d => d.Rules).ToList();
        var chips = new List<AgentChip>();

        var (modeLevel, modeWhy) = ModeReason(mode);
        var reasons = new Reasons(modeLevel, modeWhy);

        var widest = rules.Where(r => r.List == RuleList.Allow).Select(r => PermissionRuleClassifier.Classify(r.Text).Risk).DefaultIfEmpty(RuleRisk.None).Max();
        if (widest >= RuleRisk.Broad)
        {
            reasons.Add(widest == RuleRisk.Dangerous ? AgentLevel.ALotOfFreedom : AgentLevel.SomeFreedom, "Asks first, but your allow rules let some actions through without asking.");
        }

        var skip = !locks.BypassDisabled && chain.Select(d => d.SkipDangerousModePermissionPrompt).FirstOrDefault(s => s is not null) is { Value: true };
        if (skip)
        {
            reasons.Add(AgentLevel.FullControl, "Can switch to bypass mode without its warning, and bypass mode never asks.");
        }

        bool Whole(RuleList list) => rules.Any(r => r.List == list && r.Text.Trim() is "Bash" or "PowerShell" or "Bash(*)" or "PowerShell(*)");
        var shellAllowed = rules.Any(r => r.List == RuleList.Allow && Tool(r.Text) is "Bash" or "PowerShell" && PermissionRuleClassifier.Classify(r.Text).Risk == RuleRisk.Dangerous);
        chips.Add(Whole(RuleList.Deny) ? new AgentChip("Run commands: blocked", AgentLevel.AsksFirst)
            : Whole(RuleList.Ask) ? new AgentChip("Run commands: asks", AgentLevel.AsksFirst)
            : mode == "bypassPermissions" ? new AgentChip("Run commands: never asks", AgentLevel.FullControl)
            : shellAllowed ? new AgentChip("Run commands: without asking", AgentLevel.ALotOfFreedom)
            : mode is "auto" or ClaudePosture.AutoOrManual ? new AgentChip("Run commands: auto, with checks", AgentLevel.ALotOfFreedom)
            : new AgentChip("Run commands: asks", AgentLevel.AsksFirst));

        if (mode == "acceptEdits")
        {
            chips.Add(new AgentChip("Edit files: without asking", AgentLevel.SomeFreedom));
        }

        if (skip)
        {
            chips.Add(new AgentChip("Bypass warning: skipped", AgentLevel.FullControl));
        }

        if (locks.BypassDisabled)
        {
            chips.Add(new AgentChip("Bypass mode: locked off", AgentLevel.AsksFirst));
        }
        else if (mode != "bypassPermissions")
        {
            chips.Add(new AgentChip("Bypass mode: can be turned on", AgentLevel.SomeFreedom));
        }

        var denied = rules.Where(r => r.List == RuleList.Deny && Tool(r.Text) == "Read").Select(r => r.Text).ToList();
        var keysBlocked = KeyFiles.All(k => denied.Any(d => d.Contains(k, StringComparison.Ordinal)));
        chips.Add(new AgentChip(keysBlocked ? "SSH keys, AWS, .env: blocked" : "SSH keys, AWS, .env: not blocked", keysBlocked ? AgentLevel.AsksFirst : AgentLevel.CantTell));
        chips.Add(new AgentChip($"Tool servers: {posture.McpServers}", AgentLevel.CantTell));

        var hooksOff = locks.AllHooksDisabledByManaged || locks.ManagedHooksOnly || locks.NonManagedHooksDisabled;
        var plugins = hooksOff ? 0 : model.PluginHooks
            .Where(h => h.Type == "command" && h.Source.PluginId is not null && !ClaudeScanModel.IsFromDisabledPlugin(h.Source, chain))
            .Select(h => h.Source.PluginId!)
            .Distinct(StringComparer.Ordinal)
            .Count();
        var why = reasons.Why + plugins switch
        {
            0 => string.Empty,
            1 => " 1 plugin also runs commands.",
            _ => $" {plugins} plugins also run commands.",
        };

        var fix = reasons.Level == AgentLevel.FullControl
            ? RedFixes.FirstOrDefault(id => scan.Findings.Any(f => f.RuleId == id))
            : null;
        var version = model.Installation.EffectiveVersion;
        var note = mode is "auto" or ClaudePosture.AutoOrManual
            ? $"Auto mode is your choice in Claude Code's settings; {Product.DisplayName} can't change it yet."
            : null;
        return new AgentCard(AgentKind.ClaudeCode, name, version is null ? kind : $"{kind}, v{version}", reasons.Level, why, chips)
        {
            FixRuleId = fix,
            CanHarden = !locks.BypassDisabled || !keysBlocked,
            Note = note,
        };
    }

    private static AgentCard Other(AgentReport report, string name, string kind)
    {
        IEnumerable<Finding> Of(string id) => report.Findings.Where(f => f.RuleId.AsSpan(f.RuleId.IndexOf('-', StringComparison.Ordinal) + 1).SequenceEqual(id));
        bool Has(string id) => Of(id).Any();

        var chips = new List<AgentChip>();
        string? note = null;
        string? brief = null;
        List<AgentChip>? listChips = null;
        Reasons reasons;

        switch (report.Agent)
        {
            case AgentKind.Codex:
                {
                    var approval = report.Settings.GetValueOrDefault("approval_policy");
                    var sandbox = report.Settings.GetValueOrDefault("sandbox_mode");
                    var never = approval == "never";
                    switch (sandbox)
                    {
                        case "danger-full-access":
                            reasons = never
                                ? new Reasons(AgentLevel.FullControl, "Runs any command anywhere without asking: no sandbox and no prompts.")
                                : new Reasons(AgentLevel.ALotOfFreedom, "Asks before commands, but they run without a sandbox, so they can reach every file.");
                            chips.Add(never ? new AgentChip("Run commands: anywhere, without asking", AgentLevel.FullControl) : new AgentChip("Run commands: asks, no sandbox", AgentLevel.ALotOfFreedom));
                            if (reasons.Level == AgentLevel.FullControl && Has("REQUIREMENTS-LOCK"))
                            {
                                reasons = new Reasons(AgentLevel.ALotOfFreedom, "Its settings ask for no sandbox and no prompts, but your administrator's caps block that.");
                            }

                            break;
                        case "read-only":
                            reasons = new Reasons(AgentLevel.AsksFirst, never ? "Its sandbox is read-only: it can look at your files but not change them." : "Asks before changing anything; its sandbox is read-only.");
                            chips.Add(new AgentChip("Edit files: no, read-only sandbox", AgentLevel.AsksFirst));
                            break;
                        default:
                            reasons = new Reasons(AgentLevel.SomeFreedom, never ? "Works on its own inside your project folder and never goes outside it." : "Works freely inside your project folder. Asks before going outside it.");
                            chips.Add(new AgentChip("Run commands: in project, without asking", AgentLevel.SomeFreedom));
                            chips.Add(new AgentChip("Edit files: in project, without asking", AgentLevel.SomeFreedom));
                            break;
                    }

                    var projects = Of("FULL-AUTO").Concat(Of("NO-SANDBOX")).Concat(Of("NEVER-ASK")).Where(f => f.Scope == ConfigScope.Project && f.Severity >= Severity.Medium);
                    foreach (var finding in projects)
                    {
                        reasons.Add(
                            finding.RuleId.EndsWith("FULL-AUTO", StringComparison.Ordinal) ? AgentLevel.FullControl : finding.RuleId.EndsWith("NO-SANDBOX", StringComparison.Ordinal) ? AgentLevel.ALotOfFreedom : AgentLevel.SomeFreedom,
                            finding.RuleId.EndsWith("FULL-AUTO", StringComparison.Ordinal) ? "Runs any command anywhere without asking." : finding.RuleId.EndsWith("NO-SANDBOX", StringComparison.Ordinal) ? "Runs commands without a sandbox." : "Never asks before acting.",
                            finding);
                    }

                    if (report.Findings.Any(f => f.Location.Key?.StartsWith("/profiles/", StringComparison.Ordinal) == true && f.Severity >= Severity.Medium))
                    {
                        note = "A profile in its config gives it more freedom when that profile is used.";
                    }

                    break;
                }

            case AgentKind.VsCodeCopilot:
                {
                    reasons = new Reasons(AgentLevel.SomeFreedom, "Runs simple read-only commands on its own (VS Code's default). Asks for the rest.");
                    var policy = Has("POLICY-NO-AUTOAPPROVE");
                    List<Finding> everything = policy ? [] : [.. Of("YOLO"), .. Of("YOLO-LEGACY")];
                    foreach (var finding in everything)
                    {
                        reasons.Add(AgentLevel.FullControl, "Runs every tool without asking, including commands and file edits.", finding);
                    }

                    foreach (var finding in Of("PERMISSIONS-DEFAULT"))
                    {
                        reasons.Add(AgentLevel.FullControl, "Its default is to approve actions itself, without asking.", finding);
                    }

                    foreach (var finding in Of("CLAUDE-SKIP-PERMISSIONS"))
                    {
                        reasons.Add(AgentLevel.FullControl, "Its Claude agent may run without permission prompts.", finding);
                    }

                    var terminal = Of("TERMINAL-AUTO").ToList();
                    foreach (var finding in terminal)
                    {
                        reasons.Add(finding.Severity == Severity.High ? AgentLevel.FullControl : AgentLevel.ALotOfFreedom,
                            finding.Severity == Severity.High ? "Every terminal command runs without asking." : "Some terminal commands run without asking.", finding);
                    }

                    foreach (var finding in Of("EDITS-AUTO"))
                    {
                        reasons.Add(AgentLevel.ALotOfFreedom, "Edits files without asking.", finding);
                    }

                    foreach (var finding in Of("URLS-AUTO"))
                    {
                        reasons.Add(AgentLevel.ALotOfFreedom, "Fetches web pages without asking, which is a way to send data out.", finding);
                    }

                    chips.Add(everything.Count > 0 || terminal.Any(f => f.Severity == Severity.High) ? new AgentChip("Run commands: without asking", AgentLevel.FullControl)
                        : terminal.Count > 0 ? new AgentChip("Run commands: some, without asking", AgentLevel.ALotOfFreedom)
                        : new AgentChip("Run commands: read-only ones, without asking", AgentLevel.SomeFreedom));
                    chips.Add(everything.Count > 0 || Has("EDITS-AUTO") ? new AgentChip("Edit files: without asking", AgentLevel.ALotOfFreedom) : new AgentChip("Edit files: asks", AgentLevel.AsksFirst));
                    chips.Add(new AgentChip("Session mode: can't tell", AgentLevel.CantTell));
                    if (policy)
                    {
                        chips.Add(new AgentChip("Approve everything: blocked by policy", AgentLevel.AsksFirst));
                    }

                    break;
                }

            case AgentKind.CopilotCli:
                {
                    reasons = new Reasons(AgentLevel.AsksFirst, "Nothing in its settings lets it act without asking.");
                    foreach (var finding in Of("ALLOW-ALL"))
                    {
                        reasons.Add(AgentLevel.FullControl, "An environment variable on this PC lets every tool run without asking.", finding);
                    }

                    foreach (var finding in Of("TRUSTED-BROAD"))
                    {
                        reasons.Add(AgentLevel.SomeFreedom, "It trusts a whole drive or your profile, so it reads and changes files there more freely.", finding);
                    }

                    chips.Add(Has("ALLOW-ALL") ? new AgentChip("Run commands: without asking", AgentLevel.FullControl) : new AgentChip("Run commands: asks", AgentLevel.AsksFirst));
                    chips.Add(new AgentChip("Launch options: can't see", AgentLevel.CantTell));
                    break;
                }

            case AgentKind.Cursor:
                {
                    reasons = new Reasons(AgentLevel.CantTell, "Its run mode is kept inside the app, not in a file we can read.");
                    foreach (var finding in Of("SANDBOX-OFF"))
                    {
                        reasons.Add(AgentLevel.FullControl, "Its command sandbox is switched off, so commands can reach every file.", finding);
                    }

                    foreach (var finding in Of("AUTORUN"))
                    {
                        reasons.Add(AgentLevel.ALotOfFreedom, "Its settings let the agent run commands without asking.", finding);
                    }

                    foreach (var finding in Of("TERMINAL-ALLOWLIST"))
                    {
                        reasons.Add(finding.Severity == Severity.High ? AgentLevel.FullControl : AgentLevel.ALotOfFreedom,
                            finding.Severity == Severity.High ? "Any terminal command runs without asking." : "Some terminal commands run without asking.", finding);
                    }

                    foreach (var finding in Of("MCP-ALLOWLIST"))
                    {
                        reasons.Add(finding.Severity == Severity.High ? AgentLevel.ALotOfFreedom : AgentLevel.SomeFreedom, "Some tool servers' tools run without asking.", finding);
                    }

                    chips.Add(new AgentChip("Run mode: can't tell", AgentLevel.CantTell));
                    if (Has("SANDBOX-OFF"))
                    {
                        chips.Add(new AgentChip("Sandbox: off", AgentLevel.FullControl));
                    }

                    if (reasons.Level != AgentLevel.CantTell)
                    {
                        note = "Its run mode in the app can't be read, so it may allow even more.";
                    }

                    break;
                }

            case AgentKind.GeminiCli:
                {
                    reasons = new Reasons(AgentLevel.AsksFirst, "Asks before running tools or changing files.");
                    var yolo = false;
                    foreach (var finding in Of("APPROVAL-MODE"))
                    {
                        var all = finding.Evidence?.EndsWith("= yolo", StringComparison.Ordinal) == true;
                        yolo |= all;
                        reasons.Add(all ? AgentLevel.FullControl : AgentLevel.SomeFreedom, all ? "Approves every action without asking (YOLO mode)." : "Edits files without asking.", finding);
                    }

                    foreach (var finding in Of("AUTO-ACCEPT"))
                    {
                        reasons.Add(AgentLevel.SomeFreedom, "Runs tool calls it thinks are safe without asking.", finding);
                    }

                    foreach (var finding in Of("TOOL-ALLOWED"))
                    {
                        reasons.Add(finding.Severity switch { Severity.High => AgentLevel.FullControl, Severity.Medium => AgentLevel.ALotOfFreedom, _ => AgentLevel.SomeFreedom },
                            "Tools on its allow list run without asking.", finding);
                    }

                    chips.Add(yolo ? new AgentChip("Run commands: without asking", AgentLevel.FullControl) : new AgentChip("Run commands: asks", AgentLevel.AsksFirst));
                    if (Has("LOCK-YOLO"))
                    {
                        chips.Add(new AgentChip("YOLO mode: locked off", AgentLevel.AsksFirst));
                    }

                    if (Has("YOLO-NOT-BLOCKED"))
                    {
                        note = "Nothing stops someone starting it with --yolo, which approves everything.";
                    }

                    break;
                }

            case AgentKind.OpenClaw:
                {
                    // F8 step 3, from docs.openclaw.ai (design note §29): red when outsiders can message it while it can
                    // run commands, when its gateway is reachable without sign-in, or when it runs any command
                    // without asking; orange with an approved-command list and only approved senders; yellow when
                    // it can only chat.
                    var mode = report.Settings.GetValueOrDefault("exec") ?? "off";
                    var execOn = mode is not ("off" or "deny");
                    var open = Of("CHANNEL-OPEN").ToList();
                    var exposed = Of("GATEWAY-EXPOSED").ToList();
                    var who = report.Settings.GetValueOrDefault("who");
                    var does = OpenClawScanner.ExecText(mode);
                    reasons = open.Count > 0 && execOn ? new Reasons(AgentLevel.FullControl, $"{who}. It {does}.")
                        : mode == "full" ? new Reasons(AgentLevel.FullControl, $"It {does}.")
                        : execOn ? new Reasons(AgentLevel.ALotOfFreedom, $"It {does}. Only senders you approved can message it.")
                        : open.Count > 0 ? new Reasons(AgentLevel.SomeFreedom, $"{who}. It has no command tools, so they can only chat.")
                        : new Reasons(AgentLevel.SomeFreedom, "It can only chat: it has no command tools.");
                    foreach (var finding in exposed)
                    {
                        reasons.Add(finding.Severity == Severity.High ? AgentLevel.FullControl : AgentLevel.ALotOfFreedom,
                            finding.Severity == Severity.High ? "Its gateway can be reached from elsewhere without signing in." : "Its gateway can be reached from other devices.");
                    }

                    chips.Add(new AgentChip(mode switch
                    {
                        "off" or "deny" => "Run commands: no",
                        "full" => "Run commands: any, without asking",
                        "always" => "Run commands: asks every time",
                        "auto" => "Run commands: approved list, reviewer for others",
                        "ask" => "Run commands: approved list, asks for others",
                        _ => "Run commands: approved list only",
                    }, mode switch { "off" or "deny" or "always" => AgentLevel.AsksFirst, "full" => AgentLevel.FullControl, _ => AgentLevel.ALotOfFreedom }));
                    chips.Add(open.Count > 0 ? new AgentChip("Who can message it: anyone", AgentLevel.FullControl) : new AgentChip("Who can message it: people you approved", AgentLevel.AsksFirst));
                    chips.Add(exposed.Count > 0 ? new AgentChip("Gateway: reachable from other devices", AgentLevel.ALotOfFreedom) : new AgentChip("Gateway: this PC only", AgentLevel.AsksFirst));
                    if (report.Settings.GetValueOrDefault("autostart") is { } start)
                    {
                        chips.Add(new AgentChip($"Starts on its own {start}", AgentLevel.CantTell));
                    }

                    if (report.Settings.GetValueOrDefault("plugins") is { } plugins and not "0")
                    {
                        chips.Add(new AgentChip($"Plugins allowed: {plugins}", AgentLevel.CantTell));
                    }

                    note = report.Settings.GetValueOrDefault("workspace") is { } workspace ? $"Works in {workspace}" : null;

                    // F14 calm card: who can reach it, in one sentence; what it runs and whether it starts by itself.
                    if (open.Count > 0 && who is not null)
                    {
                        brief = ShortReach(who.Split("; ")[0]) + ".";
                    }

                    listChips =
                    [
                        mode switch
                        {
                            "off" or "deny" => new AgentChip("No commands", AgentLevel.AsksFirst),
                            "full" => new AgentChip("Runs any command", AgentLevel.FullControl),
                            "always" => new AgentChip("Asks for every command", AgentLevel.AsksFirst),
                            _ => new AgentChip("Runs listed commands", AgentLevel.ALotOfFreedom),
                        },
                        report.Settings.GetValueOrDefault("autostart") is { } starts
                            ? new AgentChip(starts.Contains("sign in", StringComparison.Ordinal) ? "Starts at sign-in" : $"Starts {starts}", AgentLevel.CantTell)
                            : exposed.Count > 0 ? new AgentChip("Gateway open to other devices", AgentLevel.ALotOfFreedom) : new AgentChip("Gateway: this PC only", AgentLevel.AsksFirst),
                    ];
                    break;
                }

            case AgentKind.LmStudio:
                {
                    var confirm = report.Settings.GetValueOrDefault("confirm") ?? "asks";
                    reasons = report.Servers.Count == 0 ? new Reasons(AgentLevel.AsksFirst, "It has no tool servers, so it can only chat.")
                        : confirm == "never" ? new Reasons(AgentLevel.FullControl, "It runs its tool servers' tools without asking.")
                        : confirm.StartsWith("skips", StringComparison.Ordinal) ? new Reasons(AgentLevel.SomeFreedom, "It runs some tools without asking, and asks before the rest.")
                        : new Reasons(AgentLevel.AsksFirst, "It asks before each tool runs.");
                    chips.Add(new AgentChip(confirm == "never" ? "Tool calls: never asks" : confirm == "asks" ? "Tool calls: asks" : "Tool calls: asks, with exceptions", confirm == "never" ? AgentLevel.FullControl : AgentLevel.AsksFirst));
                    break;
                }

            case AgentKind.JetBrains:
                {
                    var assistant = report.Settings.GetValueOrDefault("aiAssistant") == "installed";
                    var junie = report.Settings.GetValueOrDefault("junie") == "installed";
                    reasons = new Reasons(AgentLevel.CantTell, assistant || junie
                        ? "Its AI Assistant and Junie settings are kept inside the IDE, not in a file we read."
                        : "No AI Assistant or Junie plugin was found, and their settings live inside the IDE, so we can't tell.");
                    chips.Add(new AgentChip($"IDE: {report.Settings.GetValueOrDefault("ides") ?? "found"}", AgentLevel.CantTell));
                    chips.Add(new AgentChip(assistant ? "AI Assistant: installed" : "AI Assistant: not installed", AgentLevel.CantTell));
                    chips.Add(new AgentChip(junie ? "Junie: installed" : "Junie: not installed", AgentLevel.CantTell));
                    break;
                }

            default:
                {
                    // Claude Desktop, Windsurf, Cline, Roo Code and Continue keep their approval choices inside the app.
                    reasons = new Reasons(AgentLevel.CantTell, report.Agent == AgentKind.ClaudeDesktop
                        ? "Its permissions are kept inside the app, not in a file we can read."
                        : "Its approval settings are kept inside the app, not in a file we can read.");
                    chips.Add(new AgentChip("Run commands: can't tell", AgentLevel.CantTell));
                    if (report.Findings.Any(f => f.RuleId == "CD-POLICY-OFF"))
                    {
                        chips.Add(new AgentChip("Policy turns some tool servers off", AgentLevel.AsksFirst));
                    }

                    break;
                }
        }

        var servers = report.Servers.Where(s => !s.Disabled).ToList();
        var auto = Math.Max(servers.Count(s => s.TrustedWithoutPrompt || s.AutoApprovedTools.Count > 0), Of("MCP-AUTO-APPROVE").Count());
        if (auto > 0)
        {
            reasons.Add(AgentLevel.SomeFreedom, auto == 1 ? "One tool server runs its tools without asking." : $"{auto} tool servers run their tools without asking.");
        }

        chips.Insert(report.Agent == AgentKind.ClaudeDesktop ? 0 : chips.Count, new AgentChip(auto > 0 ? $"Tool servers: {servers.Count}, {auto} without asking" : $"Tool servers: {servers.Count}", AgentLevel.CantTell));
        return new AgentCard(report.Agent, name, report.Version is null ? kind : $"{kind}, v{report.Version}", reasons.Level, reasons.Why, chips) { Note = note, Brief = brief, ListChips = listChips };
    }

    private static string Tool(string rule)
    {
        var open = rule.IndexOf('(', StringComparison.Ordinal);
        return (open < 0 ? rule : rule[..open]).Trim();
    }
}
