using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>
/// F27d (Advisor, owner-approved 2026-10-29; design note section 51): what the scan says about the mode lock beyond
/// "blocked by policy".
/// <list type="bullet">
/// <item>A lock written in a managed source that Claude Code passes over (a registry policy outranks the files) does
/// nothing, and is said so.</item>
/// <item>While the user has asked AI Guard to watch the lock, its not being in force is a finding Watch alerts on
/// (RiskSnapshot.WatchedRules).</item>
/// </list>
/// </summary>
public static partial class ClaudeRules
{
    public const string ModeLockSkippedRule = "CC-MODE-LOCK-SKIPPED";

    public const string ModeLockGoneRule = "CC-MODE-LOCK-GONE";

    /// <summary>
    /// F27f (Advisor): findings from a managed document Claude Code passes over are kept, since the file applies again
    /// if the higher-ranked policy goes away, but they say so.
    /// </summary>
    private static void LabelSkipped(List<Finding> findings, int from)
    {
        for (var i = from; i < findings.Count; i++)
        {
            var f = findings[i];
            findings[i] = f with
            {
                Title = f.Title + " (in a managed file Claude Code currently skips)",
                Why = f.Why + " Claude Code currently skips this file because the registry policy (HKLM) outranks it; it applies again if that policy is removed.",
            };
        }
    }

    private static void ModeLockNotes(ClaudeScanModel model, ModeLockStatus status, List<Finding> findings)
    {
        var own = ModeLock.FilePath(model.Environment.ProgramFiles);
        if (status.State == ModeLockState.Skipped)
        {
            var skipped = model.Managed.First(d => d.DisableBypassPermissionsMode?.Value == "disable" || d.DisableAutoMode?.Value == "disable");
            findings.Add(new Finding
            {
                RuleId = ModeLockSkippedRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = "A mode lock is written where Claude Code doesn't read it",
                Location = skipped.Source.At(string.Empty),
                Why = "Claude Code uses only the highest managed policy on this PC. The registry policy (HKLM) outranks the files in C:\\Program Files\\ClaudeCode, so the lock in this file does nothing.",
                Fix = "Ask whoever manages the registry policy (your IT administrator) to add the lock there.",
                Scope = ConfigScope.Managed,
            });
        }

        if (model.Environment.ModeLockWatched && status.State != ModeLockState.On)
        {
            findings.Add(new Finding
            {
                RuleId = ModeLockGoneRule,
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Medium,
                Title = status.State == ModeLockState.Partial ? "The mode lock is only half there" : "The mode lock is gone",
                Location = new FindingLocation(status.Where?.Path ?? own),
                Why = "You set up a lock so Claude Code can't switch to bypass or auto mode, and asked AI Guard to watch it. "
                    + (status.State == ModeLockState.Partial
                        ? "One of the two settings is no longer in force."
                        : "It is no longer in force, so a session can switch to a mode that stops asking first."),
                Fix = "If you removed it on purpose, turn off \"Watch the lock\" on the Protection page. If not, follow the lock steps there again, and find out what changed the file.",
                Scope = ConfigScope.Managed,
            });
        }
    }
}
