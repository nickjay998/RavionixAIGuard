using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.Views;

/// <summary>The plain answer for one permission row. Colour-free: the window spells it out.</summary>
public enum PermissionState
{
    NotSet = 0,
    Allow = 1,
    Ask = 2,
    Deny = 3,
}

/// <summary>
/// One row of the Permissions tab: what it is, the answer, a short explanation and the file the answer
/// comes from. <see cref="Id"/> is stable ("mode", "bypass", "run", ...) so the window can attach the
/// matching one-click fix. <see cref="Places"/> are the exact settings that decide the answer; a finding
/// at one of them belongs to the row. Everything shown is a setting value or a rule pattern; no secret is held.
/// </summary>
public sealed record PermissionRow(string Id, string Label, PermissionState State, string Answer, string Detail, string Source)
{
    public IReadOnlyList<FindingLocation> Places { get; init; } = [];

    /// <summary>The report items about the settings behind this row.</summary>
    public IReadOnlyList<Risk.RiskItem> Findings(IEnumerable<Risk.RiskItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        return [.. items.Where(i => i.Sources.Any(s => Places.Any(p => string.Equals(p.Path, s.Location.Path, StringComparison.OrdinalIgnoreCase) && p.Key == s.Location.Key)))];
    }
}

/// <summary>The rows for one agent, Claude Code first.</summary>
public sealed record AgentPermissions(AgentKind Agent, string Name, IReadOnlyList<PermissionRow> Rows, string? Note);

/// <summary>
/// The Permissions tab (M6e F5), built from what the scan already read; nothing is read here. For Claude
/// Code it covers the user's own settings and any admin policy (not a single project's files): the
/// default mode, whether bypass mode can be used and starts with its warning, and the allow, ask and deny
/// rules for running commands, editing and reading files, the web and MCP tools. Deny wins over ask, and
/// ask over allow (https://code.claude.com/docs/en/permissions). Deny and ask rules hold in every mode,
/// including bypassPermissions ("Actions no mode auto-approves",
/// https://code.claude.com/docs/en/permission-modes, checked 2026-10-10). Other agents get a read-only summary.
/// </summary>
public static class PermissionSummary
{
    private const string BuiltIn = "Built-in default (no setting)";

    private static readonly (string Id, string Label, string[] Tools)[] Categories =
    [
        ("run", "Run commands", ["Bash", "PowerShell"]),
        ("edit", "Edit files", ["Edit", "Write", "MultiEdit", "NotebookEdit"]),
        ("read", "Read files", ["Read", "Glob", "Grep"]),
        ("web", "Use the web", ["WebFetch", "WebSearch"]),
    ];

    public static IReadOnlyList<AgentPermissions> Build(MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var agents = new List<AgentPermissions> { Claude(result.ClaudeCode.Model) };
        foreach (var report in result.Agents.Where(a => a.Agent != AgentKind.ClaudeCode && (a.Evidence.Count > 0 || a.Servers.Count > 0 || a.Findings.Count > 0)))
        {
            agents.Add(Other(report));
        }

        return agents;
    }

    private static AgentPermissions Claude(ClaudeScanModel model)
    {
        var found = model.Installation.Installed || model.User is not null || model.Inventory.Count > 0 || model.UserServers.Count > 0;
        if (!found)
        {
            return new AgentPermissions(AgentKind.ClaudeCode, "Claude Code", [], "Claude Code was not found on this PC.");
        }

        var chain = model.AppliedChain.ToList();
        var locks = ClaudeRules.Locks.From(model, chain);
        var posture = ClaudePosture.For(model, null);
        var rows = new List<PermissionRow>();

        // With no defaultMode, the built-in start mode applies (ClaudePosture, the same logic as the reports).
        var unset = posture.ModeIsBuiltIn;
        var mode = posture.EffectiveMode == ClaudePosture.AutoOrManual ? "unknown" : posture.EffectiveMode;

        var (modeState, modeAnswer) = mode switch
        {
            "bypassPermissions" => (PermissionState.Allow, "Never asks (bypassPermissions)"),
            "auto" when unset => (PermissionState.Allow, "Not set: starts in auto mode on this version (a classifier decides)"),
            "auto" => (PermissionState.Allow, "A classifier decides (auto)"),
            "unknown" => (PermissionState.NotSet, "Not set: auto mode on Claude Code 2.1.283 and later, otherwise depends on your plan"),
            "acceptEdits" => (PermissionState.Allow, "Edits files without asking (acceptEdits)"),
            "plan" => (PermissionState.Ask, "Plans only, asks before changes (plan)"),
            "dontAsk" => (PermissionState.Deny, "Denies anything not allowed (dontAsk)"),
            _ when unset => (PermissionState.Ask, "Not set: Manual, asks first (auto mode is turned off)"),
            _ => (PermissionState.Ask, "Manual: asks first (default)"),
        };
        rows.Add(new PermissionRow("mode", "Default mode", modeState, modeAnswer, "How Claude Code starts in a new terminal or VS Code session.", posture.ModeSource?.Path ?? BuiltIn)
        {
            Places = [.. chain.Select(d => d.DefaultMode?.Location).OfType<FindingLocation>()],
        });

        var bypassLock = locks.BypassBy;
        rows.Add(locks.BypassDisabled
            ? new PermissionRow("bypass", "Bypass mode", PermissionState.Deny, "Locked off", "Nobody can switch to bypassPermissions.", bypassLock!.DisableBypassPermissionsMode!.Location.Path) { Places = [bypassLock.DisableBypassPermissionsMode.Location] }
            : new PermissionRow("bypass", "Bypass mode", PermissionState.NotSet, "Can be turned on", "Anyone can start Claude Code with bypassPermissions, which skips every prompt.", BuiltIn));

        var skip = chain.Select(d => d.SkipDangerousModePermissionPrompt).FirstOrDefault(s => s is not null);
        rows.Add(skip is { Value: true }
            ? new PermissionRow("skip-warning", "Warning before bypass mode", PermissionState.Allow, "Skipped", "Bypass mode starts without its warning.", skip.Location.Path) { Places = [skip.Location] }
            : new PermissionRow("skip-warning", "Warning before bypass mode", PermissionState.Ask, "Shown", "Bypass mode asks you to confirm before it starts.", skip?.Location.Path ?? BuiltIn) { Places = skip is null ? [] : [skip.Location] });

        // With "managed rules only", the user's own rules are ignored.
        var rules = chain.Where(d => !locks.ManagedRulesOnly || d.Source.Scope == ConfigScope.Managed).SelectMany(d => d.Rules).ToList();
        foreach (var (id, label, tools) in Categories)
        {
            rows.Add(Category(id, label, rules.Where(r => tools.Contains(Tool(r.Text), StringComparer.Ordinal)).ToList(), mode, id == "edit"));
        }

        rows.Add(Category("mcp", "Tools from tool servers", rules.Where(r => Tool(r.Text).StartsWith("mcp__", StringComparison.Ordinal)).ToList(), mode, acceptEditsAllows: false));

        var autoProject = chain.Select(d => d.EnableAllProjectMcpServers).FirstOrDefault(s => s is not null);
        rows.Add(autoProject is { Value: true }
            ? new PermissionRow("mcp-project", "Tool servers from projects", PermissionState.Allow, "Approved automatically", "Every server in a project's .mcp.json starts without asking.", autoProject.Location.Path) { Places = [autoProject.Location] }
            : new PermissionRow("mcp-project", "Tool servers from projects", PermissionState.Ask, "Asks per server", "A project's .mcp.json servers start only after you approve them.", autoProject?.Location.Path ?? BuiltIn));

        var note = locks.ManagedRulesOnly ? "Your administrator allows only managed permission rules; your own rules are ignored." : null;
        return new AgentPermissions(AgentKind.ClaudeCode, "Claude Code", rows, note);
    }

    /// <summary>
    /// A rule with no "(...)" covers the whole tool and decides the row. Rules with a pattern are listed as
    /// exceptions. With no whole-tool rule the answer comes from the mode.
    /// </summary>
    private static PermissionRow Category(string id, string label, List<PermissionRule> rules, string mode, bool acceptEditsAllows)
    {
        PermissionRule? Whole(RuleList list) => rules.FirstOrDefault(r => r.List == list && !r.Text.Contains('(', StringComparison.Ordinal));
        var whole = Whole(RuleList.Deny) ?? Whole(RuleList.Ask) ?? Whole(RuleList.Allow);

        var (state, answer) = whole switch
        {
            { List: RuleList.Deny } => (PermissionState.Deny, "Deny"),
            { List: RuleList.Ask } => (PermissionState.Ask, "Ask"),
            { List: RuleList.Allow } => (PermissionState.Allow, "Allow"),
            _ when mode is "bypassPermissions" => (PermissionState.Allow, "Not set (bypass mode allows it)"),
            _ when mode is "acceptEdits" && acceptEditsAllows => (PermissionState.Allow, "Not set (acceptEdits allows it)"),
            _ when mode is "dontAsk" => (PermissionState.Deny, "Not set (dontAsk denies it)"),
            _ when mode is "auto" => (PermissionState.NotSet, "Not set (auto mode's classifier decides)"),
            _ when mode is "unknown" => (PermissionState.NotSet, "Not set (asks, or auto mode decides)"),
            _ => (PermissionState.NotSet, "Not set (asks)"),
        };

        var parts = new List<string>();
        foreach (var (list, word) in new[] { (RuleList.Allow, "Allowed"), (RuleList.Ask, "Asks for"), (RuleList.Deny, "Denied") })
        {
            var some = rules.Where(r => r.List == list && r != whole).Select(r => r.Text).Distinct(StringComparer.Ordinal).ToList();
            if (some.Count > 0)
            {
                parts.Add($"{word}: {string.Join(", ", some.Take(5))}{(some.Count > 5 ? $" and {some.Count - 5} more" : string.Empty)}");
            }
        }

        var detail = parts.Count == 0 ? "No rules for this." : string.Join(". ", parts) + ".";
        var sources = rules.Select(r => r.Source.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return new PermissionRow(id, label, state, answer, DisplayText.Sanitize(detail, 600), sources.Count == 0 ? BuiltIn : string.Join("; ", sources))
        {
            Places = [.. rules.Select(r => r.Source.At(r.Key))],
        };
    }

    private static string Tool(string rule)
    {
        var open = rule.IndexOf('(', StringComparison.Ordinal);
        return (open < 0 ? rule : rule[..open]).Trim();
    }

    private static AgentPermissions Other(AgentReport report)
    {
        var servers = report.Servers.Where(s => !s.Disabled).ToList();
        var autoApproved = servers.Count(s => s.TrustedWithoutPrompt || s.AutoApprovedTools.Count > 0);
        var rows = new List<PermissionRow>
        {
            new("approval", "How it asks", report.ApprovalSummary is null ? PermissionState.NotSet : PermissionState.Ask, report.ApprovalSummary is null ? "Not reported" : "See detail", DisplayText.Sanitize(report.ApprovalSummary ?? "The scan has no approval setting to show for this agent.", 600), (report.Evidence.Count > 0 ? report.Evidence[0].Path : "Not found")),
            new("mcp", "Tool servers", servers.Count == 0 ? PermissionState.NotSet : PermissionState.Allow, servers.Count == 0 ? "None set up" : $"{servers.Count} set up", servers.Count == 0 ? "No tool servers in this agent's configs." : DisplayText.Sanitize(string.Join(", ", servers.Select(s => s.Name).Take(10)), 600), servers.Select(s => s.Source.Path).Distinct(StringComparer.OrdinalIgnoreCase).FirstOrDefault() ?? "Not found"),
            new("mcp-auto", "Tool server tools approved ahead", autoApproved == 0 ? PermissionState.NotSet : PermissionState.Allow, autoApproved == 0 ? "None" : autoApproved == 1 ? "1 server" : $"{autoApproved} servers", autoApproved == 0 ? "No server skips confirmation." : "Some servers' tools run without asking (autoApprove, alwaysAllow or trust).", servers.FirstOrDefault(s => s.TrustedWithoutPrompt || s.AutoApprovedTools.Count > 0)?.Source.Path ?? "Not found"),
        };

        return new AgentPermissions(report.Agent, report.Name, rows, "Read only. To change it, follow the steps on the Findings tab.");
    }
}
