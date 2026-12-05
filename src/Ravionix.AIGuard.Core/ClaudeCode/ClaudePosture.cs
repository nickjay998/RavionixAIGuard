using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.ClaudeCode;

public enum ApprovalLevel
{
    /// <summary>Asks before acting (default, plan, dontAsk).</summary>
    Manual = 0,

    /// <summary>Some actions run without asking (acceptEdits, or broad allow rules).</summary>
    Partial = 1,

    /// <summary>Acts without asking (bypassPermissions), or a classifier decides (auto).</summary>
    Automatic = 2,
}

/// <summary>
/// The effective answer, for one project (or for the user when no project was scanned), to the five
/// questions in the design note: does it ask, is it sandboxed, which MCP servers, which pre-approved
/// tools, does it run hooks.
/// </summary>
public sealed record ClaudePosture
{
    public string? Project { get; init; }

    /// <summary>
    /// The mode a new session starts in: a defaultMode value, or, when nothing sets one, the built-in start
    /// mode (<see cref="AutoOrManual"/> when it depends on a version or plan the scan cannot see).
    /// </summary>
    public required string EffectiveMode { get; init; }

    /// <summary>True when no settings file chose the mode, so Claude Code's built-in start mode applies.</summary>
    public bool ModeIsBuiltIn { get; init; }

    /// <summary>The <see cref="EffectiveMode"/> value when the built-in start mode cannot be known offline.</summary>
    public const string AutoOrManual = "auto or default";

    /// <summary>Where the effective mode came from, or null when it is the built-in default.</summary>
    public FindingLocation? ModeSource { get; init; }

    public required ApprovalLevel Approval { get; init; }

    /// <summary>Claude Code's sandbox is not supported on native Windows (code.claude.com/docs/en/setup).</summary>
    public bool Sandboxed { get; init; }

    public required int ActiveHooks { get; init; }

    public required int McpServers { get; init; }

    public required int RiskyAllowRules { get; init; }

    public required TrustState Trust { get; init; }

    /// <summary>
    /// "Applies once trusted" is assumed when the trust state is unknown, since that is when an attack lands.
    /// The start mode follows https://code.claude.com/docs/en/permission-modes ("Which mode a session starts
    /// in", checked 2026-10-10): the first defaultMode that applies; "auto" from project files falls back to the
    /// built-in start mode and "bypassPermissions" from project files to Manual; with none, auto on v2.1.283 and
    /// later, Manual when disableAutoMode is set, and plan-dependent before (reported as <see cref="AutoOrManual"/>).
    /// An unset mode is Anthropic's default, never a finding; this only makes the posture line true.
    /// </summary>
    public static ClaudePosture For(ClaudeScanModel model, ClaudeProjectModel? project)
    {
        ArgumentNullException.ThrowIfNull(model);

        // Strongest first: managed (F27f: only what Claude Code applies), then local, shared project, user.
        var chain = model.AppliedManaged
            .Concat(model.UserPolicyApplied ? [model.UserPolicy!] : [])
            .Concat(project?.Local is null ? [] : [project.Local])
            .Concat(project?.Shared is null ? [] : [project.Shared])
            .Concat(model.User is null ? [] : [model.User])
            .ToList();

        var locks = ClaudeRules.Locks.From(model, chain);
        var version = model.Installation.EffectiveVersion;

        Located<string>? mode = null;
        var builtIn = true;
        foreach (var doc in chain)
        {
            if (doc.DefaultMode is not { } candidate)
            {
                continue;
            }

            var fromProject = doc.Source.Scope is ConfigScope.Project or ConfigScope.Local;

            // "auto" from a project file does not take effect, and the built-in start mode applies.
            if (fromProject && candidate.Value == "auto")
            {
                break;
            }

            // "bypassPermissions" from a project file does not take effect on current versions, and the session
            // starts in Manual; an unknown version is assumed vulnerable.
            if (fromProject && candidate.Value == "bypassPermissions" && version is not null && version >= ClaudeVersion.ProjectBypassIgnoredFrom)
            {
                builtIn = false;
                break;
            }

            mode = candidate;
            builtIn = false;
            break;
        }

        var effective = mode?.Value ?? (!builtIn || locks.AutoDisabled
            ? "default"
            : version is not null && version >= ClaudeVersion.AutoStartFrom ? "auto" : AutoOrManual);
        if ((effective == "bypassPermissions" && locks.BypassDisabled) || (effective == "auto" && locks.AutoDisabled))
        {
            effective = "default";
            mode = null;
        }

        var rulesIgnored = locks.ManagedRulesOnly;
        var risky = chain
            .Where(d => !rulesIgnored || d.Source.Scope == ConfigScope.Managed)
            .SelectMany(d => d.Rules)
            .Count(r => r.List == RuleList.Allow && PermissionRuleClassifier.Classify(r.Text).Risk >= RuleRisk.Broad);

        var approval = effective switch
        {
            // The built-in start mode the scan cannot pin down is reported as its less careful case.
            "bypassPermissions" or "auto" or AutoOrManual => ApprovalLevel.Automatic,
            "acceptEdits" => ApprovalLevel.Partial,
            _ => risky > 0 ? ApprovalLevel.Partial : ApprovalLevel.Manual,
        };

        var userChain = model.AppliedChain.ToList();
        var hooks = chain.SelectMany(d => d.Hooks).Concat(model.PluginHooks.Where(h => !ClaudeScanModel.IsFromDisabledPlugin(h.Source, userChain))).Count(h =>
            !locks.AllHooksDisabledByManaged
            && (h.Source.Scope == ConfigScope.Managed || (!locks.ManagedHooksOnly && !locks.NonManagedHooksDisabled)));

        var servers = model.ManagedServers.Count
            + (locks.ManagedMcpOnly ? 0 : model.UserServers.Count
                + model.PluginServers.Count(s => !ClaudeScanModel.IsFromDisabledPlugin(s.Source, userChain))
                + (project is null ? 0 : project.McpFileServers.Count + project.LocalServers.Count));

        return new ClaudePosture
        {
            Project = project?.Root,
            EffectiveMode = effective,
            ModeSource = mode?.Location,
            ModeIsBuiltIn = builtIn && mode is null,
            Approval = approval,
            Sandboxed = false,
            ActiveHooks = hooks,
            McpServers = servers,
            RiskyAllowRules = risky,
            Trust = project?.Trust ?? TrustState.Unknown,
        };
    }
}
