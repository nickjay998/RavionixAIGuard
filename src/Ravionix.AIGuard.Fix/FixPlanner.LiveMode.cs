using Ravionix.AIGuard.Core.ClaudeCode;

namespace Ravionix.AIGuard.Fix;

/// <summary>
/// F27b (Advisor, owner-approved 2026-10-29; design note section 51): Live mode watch's hook, added to and removed
/// from the user's own ~/.claude/settings.json through the usual preview, Windows Hello where it makes AI Guard less
/// watchful, and the undo list.
/// <list type="bullet">
/// <item>On: one group per event (UserPromptSubmit; PreToolUse, PostToolUse and PermissionRequest with the matcher "*"),
/// each running AI Guard's helper with a 5 s timeout. Appended to the "hooks" object, which is created when missing:
/// the user's own hooks are never replaced or changed. An event that already has AI Guard's hook is skipped.</item>
/// <item>Off: exactly the hooks whose command is AI Guard's (the exact string), each with its group when it is the
/// group's only hook. Nothing else in the file is touched.</item>
/// </list>
/// A settings file that can't be read safely, or that the organisation manages, gets no plan and a reason.
/// </summary>
public static partial class FixPlanner
{
    public const string LiveModeOnRule = "LIVE-MODE-ON";

    public const string LiveModeOffRule = "LIVE-MODE-OFF";

    /// <summary>Seconds Claude Code waits for the helper before going on without it.</summary>
    public const int LiveModeHookTimeout = 5;

    /// <summary>The group added for one event, as JSON.</summary>
    public static string LiveModeGroup(string hookEvent, string command)
    {
        ArgumentNullException.ThrowIfNull(hookEvent);
        ArgumentNullException.ThrowIfNull(command);
        var handler = $"{{\"type\":\"command\",\"command\":{JsonInserter.Quote(command)},\"timeout\":{LiveModeHookTimeout}}}";
        return hookEvent == "UserPromptSubmit"
            ? $"{{\"hooks\":[{handler}]}}"
            : $"{{\"matcher\":\"*\",\"hooks\":[{handler}]}}";
    }

    public static FixOffer LiveModeOn(ClaudeScanModel model, string command)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(command);

        var user = model.User;
        if (user is null)
        {
            return FixOffer.No("You have no Claude Code settings file (~/.claude/settings.json) yet. Start Claude Code once, then scan again.");
        }

        if (Usable(user) is { } unusable)
        {
            return unusable;
        }

        if (ModeLock.InForce(model, d => d.AllowManagedHooksOnly, v => v)?.Value == true)
        {
            return FixOffer.No("Your organisation's managed settings allow only their own hooks, so Live mode watch can't run here. Ask your IT administrator.");
        }

        var parsed = ClaudeRules.ParsedCommand(command);
        var present = user.Hooks.Where(h => h.Type == "command" && h.Command == parsed).Select(h => h.Event).ToHashSet(StringComparer.Ordinal);
        var inserts = ClaudeRules.LiveModeEvents
            .Where(e => !present.Contains(e))
            .Select(e => new FixInsert(InsertKind.Item, Core.Json.JsonPointer.Of("hooks", e), LiveModeGroup(e, command),
                $"hooks.{e}: {LiveModeGroup(e, command)}"))
            .ToList();
        if (inserts.Count == 0)
        {
            return FixOffer.No("AI Guard's hook is already in your Claude Code settings.");
        }

        return new FixOffer(new FixPlan
        {
            RuleId = LiveModeOnRule,
            Title = "Turn on Live mode watch for Claude Code",
            FilePath = user.Source.Path,
            Scope = user.Source.Scope,
            KeyPath = inserts[0].KeyPath,
            SettingName = "hooks",
            Inserts = inserts,
            ExpectedSha256 = user.Source.ContentSha256!,
            Notes =
            [
                "Claude Code runs AI Guard's helper each time you send a prompt or it uses a tool. It adds about 0.07 s before each action.",
                "The helper reads only the mode, the tool name and the folder, never your conversation, and tells AI Guard on this PC. Nothing leaves your PC.",
                "Your own hooks stay exactly as they are.",
                "Claude Code sessions that are already open start using it when you restart them.",
            ],
        }, null);
    }

    public const string LiveModeRepointRule = "LIVE-MODE-REPOINT";

    /// <summary>
    /// F27c: the first half of "Point it at this copy": removing the hooks that run a helper of AI Guard's name from
    /// somewhere else (<see cref="ClaudeRules.IsHelperCommand"/>), each with its group when it is alone. The app then adds
    /// this copy's hooks with <see cref="LiveModeOn"/>; the preview shows both halves first.
    /// </summary>
    public static FixOffer LiveModeRepoint(ClaudeScanModel model, string command)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(command);

        var user = model.User;
        var parsed = ClaudeRules.ParsedCommand(command);
        var others = user?.Hooks.Where(h => h.Type == "command" && h.Command != parsed && ClaudeRules.IsHelperCommand(h.Command)).ToList() ?? [];
        if (user is null || others.Count == 0)
        {
            return FixOffer.No("No hook points to another copy of AI Guard.");
        }

        if (Usable(user) is { } unusable)
        {
            return unusable;
        }

        var removals = others.Select(h => HookTarget(user, h).Removal)
            .DistinctBy(r => r.KeyPath, StringComparer.Ordinal)
            .OrderByDescending(r => r.KeyPath[..r.KeyPath.LastIndexOf('/')], StringComparer.Ordinal)
            .ThenByDescending(r => Index(r.KeyPath))
            .ToList();
        return new FixOffer(new FixPlan
        {
            RuleId = LiveModeRepointRule,
            Title = "Point Live mode watch at this copy of AI Guard",
            FilePath = user.Source.Path,
            Scope = user.Source.Scope,
            KeyPath = removals[0].KeyPath,
            SettingName = "hooks",
            Removals = removals,
            ExpectedSha256 = user.Source.ContentSha256!,
            Notes = ["Your other hooks stay as they are."],
        }, null);
    }

    public static FixOffer LiveModeOff(ClaudeScanModel model, string command)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(command);

        var user = model.User;
        var parsed = ClaudeRules.ParsedCommand(command);
        var ours = user?.Hooks.Where(h => h.Type == "command" && h.Command == parsed).ToList() ?? [];
        if (user is null || ours.Count == 0)
        {
            return FixOffer.No("AI Guard's hook isn't in your Claude Code settings, so there is nothing to remove.");
        }

        if (Usable(user) is { } unusable)
        {
            return unusable;
        }

        // Later entries first, so removing one never moves another the plan still names.
        var removals = ours.Select(h => HookTarget(user, h).Removal)
            .DistinctBy(r => r.KeyPath, StringComparer.Ordinal)
            .OrderByDescending(r => r.KeyPath[..r.KeyPath.LastIndexOf('/')], StringComparer.Ordinal)
            .ThenByDescending(r => Index(r.KeyPath))
            .Select(r => r with { Display = r.Display.Replace(command, "AI Guard's helper", StringComparison.Ordinal) })
            .ToList();
        return new FixOffer(new FixPlan
        {
            RuleId = LiveModeOffRule,
            Title = "Turn off Live mode watch for Claude Code",
            FilePath = user.Source.Path,
            Scope = user.Source.Scope,
            KeyPath = removals[0].KeyPath,
            SettingName = "hooks",
            Removals = removals,
            ExpectedSha256 = user.Source.ContentSha256!,
            Notes =
            [
                "Only AI Guard's own hook is removed; your other hooks stay as they are.",
                "AI Guard will no longer notice a Claude Code session switching to auto or bypass mode.",
            ],
        }, null);
    }
}
