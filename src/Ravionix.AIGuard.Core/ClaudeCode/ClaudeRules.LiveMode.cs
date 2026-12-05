using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>
/// F27b (Advisor, owner-approved 2026-10-29; design note section 51): AI Guard's own Claude Code hook for Live mode
/// watch, and what can stop it.
/// <list type="bullet">
/// <item>A user hook whose command is exactly this copy's (<see cref="IO.ScanEnvironment.OwnHookCommand"/>) is AI
/// Guard's: one Info note instead of "Your settings start a program on their own". A program merely named like the
/// helper elsewhere is not recognised and stays a finding.</item>
/// <item>While Live mode watch is on: its hook missing from ~/.claude/settings.json, disableAllHooks in any settings
/// file that applies, or the organisation's allowManagedHooksOnly, each said plainly with who switched it off. Watch
/// alerts when one appears (RiskSnapshot.WatchedRules).</item>
/// </list>
/// </summary>
public static partial class ClaudeRules
{
    public const string OwnHookRule = "CC-HOOK-AIGUARD";

    public const string LiveModeHookMissingRule = "CC-LIVE-MODE-HOOK-MISSING";

    public const string LiveModeAllHooksOffRule = "CC-LIVE-MODE-ALL-HOOKS-OFF";

    public const string LiveModeManagedOnlyRule = "CC-LIVE-MODE-MANAGED-ONLY";

    /// <summary>F27c: a hook that runs a helper of AI Guard's name from somewhere other than this copy.</summary>
    public const string LiveModeStaleRule = "CC-LIVE-MODE-STALE";

    /// <summary>
    /// F27c: the command runs a program named like AI Guard's helper (aiguard-hook.exe), wherever it is. Used only to say
    /// that a hook points to another copy; it never makes a hook count as AI Guard's own.
    /// </summary>
    public static bool IsHelperCommand(string? command)
    {
        var text = command?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var program = text[0] == '"'
            ? text[1..].Split('"')[0]
            : text.Split(' ', 2)[0];
        var name = program.Replace('/', '\\');
        name = name[(name.LastIndexOf('\\') + 1)..];
        return name.Equals("aiguard-hook.exe", StringComparison.OrdinalIgnoreCase) || name.Equals("aiguard-hook", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The events the hook is added to; UserPromptSubmit and PreToolUse are the ones it can't do without.</summary>
    public static IReadOnlyList<string> LiveModeEvents { get; } = ["UserPromptSubmit", "PreToolUse", "PostToolUse", "PermissionRequest"];

    /// <summary>The command as the settings parser keeps it (masked and sanitised), so the two compare.</summary>
    public static string ParsedCommand(string command) => DisplayText.Sanitize(SecretMasker.MaskCommandText(command), 1024);

    private static void LiveMode(ClaudeScanModel model, List<Finding> findings)
    {
        var environment = model.Environment;
        if (environment.OwnHookCommand is not { Length: > 0 } own)
        {
            return;
        }

        var parsed = ParsedCommand(own);
        var user = model.User;
        var ours = user?.Hooks.Where(h => h.Type == "command" && string.Equals(h.Command, parsed, StringComparison.Ordinal)).ToList() ?? [];
        if (ours.Count > 0)
        {
            // AI Guard's own hook is not "a program your settings start": one Info note in place of its hook findings.
            var places = ours.Select(h => h.Source.At(h.Key)).ToHashSet();
            findings.RemoveAll(f => f.RuleId is "CC-HOOK-USER" or "CC-HOOK-DISABLED" && places.Contains(f.Location));
            findings.Add(new Finding
            {
                RuleId = OwnHookRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = "AI Guard's Live mode watch hook",
                Location = new FindingLocation(user!.Source.Path, "/hooks"),
                Evidence = $"{string.Join(", ", ours.Select(h => h.Event).Distinct(StringComparer.Ordinal))}: {parsed}",
                Why = "Claude Code runs AI Guard's helper when you send a prompt or it uses a tool, so AI Guard knows each session's mode. The helper reads only the mode, the tool name and the folder, never your conversation.",
                Fix = "Nothing to do. To remove it, turn Live mode watch off on the Protection page.",
                Confidence = Confidence.Certain,
                Scope = ConfigScope.User,
            });
        }

        // F27c: hooks that run a helper of AI Guard's name from somewhere else: an older install, a developer build, or
        // something else using the name. Said once, with a way to point them at this copy.
        var others = user?.Hooks.Where(h => h.Type == "command" && !string.Equals(h.Command, parsed, StringComparison.Ordinal) && IsHelperCommand(h.Command)).ToList() ?? [];
        if (others.Count > 0)
        {
            var places = others.Select(h => h.Source.At(h.Key)).ToHashSet();
            findings.RemoveAll(f => f.RuleId is "CC-HOOK-USER" or "CC-HOOK-DISABLED" && places.Contains(f.Location));
            findings.Add(new Finding
            {
                RuleId = LiveModeStaleRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Medium,
                Title = "Live mode watch points to another copy of AI Guard",
                Location = new FindingLocation(user!.Source.Path, "/hooks"),
                Evidence = $"{string.Join(", ", others.Select(h => h.Event).Distinct(StringComparer.Ordinal))}: {others[0].Command}",
                Why = "A hook in your Claude Code settings runs aiguard-hook.exe from a different place than this copy of AI Guard: an older install, a developer build, or something else using the name. If you didn't install AI Guard there, treat it as suspicious.",
                Fix = "On the Protection page, use Point it at this copy: it replaces those hooks with this copy's, after you see the change and confirm it's you.",
                Confidence = Confidence.Inferred,
                Scope = ConfigScope.User,
            });
        }

        if (!environment.LiveModeOn)
        {
            return;
        }

        var settingsPath = user?.Source.Path ?? Path.Combine(environment.ClaudeConfigDir, "settings.json");
        var present = ours.Select(h => h.Event).ToHashSet(StringComparer.Ordinal);
        if (!present.Contains("UserPromptSubmit") || !present.Contains("PreToolUse"))
        {
            findings.Add(new Finding
            {
                RuleId = LiveModeHookMissingRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Medium,
                Title = "Live mode watch is on, but its hook is gone",
                Location = new FindingLocation(settingsPath, "/hooks"),
                Why = "AI Guard's hook is no longer in your Claude Code settings, so a session switching to auto or bypass mode won't be noticed. Something or someone removed it.",
                Fix = "Turn Live mode watch off and on again on the Protection page to add it back, and check what changed your settings file.",
                Confidence = Confidence.Certain,
                Scope = ConfigScope.User,
            });
        }

        // F27e: a managed document Claude Code passes over (ModeLock.Sources) switches nothing off.
        var applied = ModeLock.Sources(model).Applied;
        foreach (var doc in model.AllDocuments.Where(d => d.DisableAllHooks?.Value == true && (!model.Managed.Contains(d) || applied.Contains(d))))
        {
            var project = doc.Source.Scope is ConfigScope.Project or ConfigScope.Local;
            findings.Add(new Finding
            {
                RuleId = LiveModeAllHooksOffRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Medium,
                Title = project ? "Live mode watch is switched off in a project" : "Live mode watch was switched off by a settings file",
                Location = doc.Source.At(doc.DisableAllHooks!.Key),
                Evidence = "disableAllHooks: true",
                Why = project
                    ? "This project's settings turn off every hook, AI Guard's too, so sessions in this folder aren't watched."
                    : doc.Source.Scope == ConfigScope.Managed
                        ? "Your organisation's managed settings turn off every hook, AI Guard's too, so no session is watched."
                        : "This settings file turns off every hook, AI Guard's too, so no session is watched.",
                Fix = doc.Source.Scope == ConfigScope.Managed
                    ? "Ask your IT administrator; the setting is theirs."
                    : "If you didn't set this, remove disableAllHooks from the file.",
                Confidence = Confidence.Certain,
                Scope = doc.Source.Scope,
            });
        }

        // F27e: only the managed policy Claude Code applies counts (ModeLock.Sources).
        if (ModeLock.InForce(model, d => d.AllowManagedHooksOnly, v => v) is { Value: true } managedOnly)
        {
            var doc = model.Managed.First(d => ReferenceEquals(d.AllowManagedHooksOnly, managedOnly));
            findings.Add(new Finding
            {
                RuleId = LiveModeManagedOnlyRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = "Your organisation allows only its own hooks",
                Location = doc.Source.At(doc.AllowManagedHooksOnly!.Key),
                Evidence = "allowManagedHooksOnly: true",
                Why = "Your organisation's managed settings let only their own hooks run, so AI Guard's Live mode watch hook can't run on this PC.",
                Fix = "Ask your IT administrator if you want Live mode watch; the setting is theirs.",
                Confidence = Confidence.Certain,
                Scope = ConfigScope.Managed,
            });
        }
    }
}
