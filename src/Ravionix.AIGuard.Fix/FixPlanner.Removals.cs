using System.Globalization;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Fix;

/// <summary>
/// F9 (owner-approved 2026-10-20): removing a risky entry from a project folder's Claude Code settings. One list
/// entry per removal, by its pointer, in .claude\settings.local.json or the shared .claude\settings.json:
/// <list type="bullet">
/// <item><c>CC-RULE-ALLOW-PROJECT</c>: a rule that allows every command (Bash, Bash(*), PowerShell(*)); when a
/// folder has none, a rule that allows every website (WebFetch, WebFetch(*)). Narrower rules get no button.</item>
/// <item><c>SEC-*</c> in a permission rule: the approved command that holds a token. It can't be undone: the undo
/// list never keeps a copy of a token (the reviewer's ruling), and the user is told to change the token too.</item>
/// <item><c>CC-HOOK-PROJECT</c>, <c>CC-HOOK-SESSIONSTART-PROJECT</c>, <c>CC-HOOK-DOWNLOAD-EXEC</c> in a project file:
/// the hook, or its whole group when it is the group's only hook.</item>
/// </list>
/// The same entry in the folder's copies (and, for a token, in the other places it was found) becomes a fix of its
/// own in <see cref="FixPlan.Copies"/>. Everything shown is masked; the plan holds pointers, never entry text.
/// </summary>
public static partial class FixPlanner
{
    public const string SharedNote = "This file may be shared with others through git; removing it changes it for them too.";

    public const string NoUndoNote = "This can't be undone. Claude Code will simply ask you again the next time this command runs.";

    private static readonly HashSet<string> WholeShellRules = new(StringComparer.Ordinal) { "Bash", "Bash(*)", "Bash(:*)", "PowerShell", "PowerShell(*)" };

    private static readonly HashSet<string> AnyWebsiteRules = new(StringComparer.Ordinal) { "WebFetch", "WebFetch(*)" };

    private static readonly string[] ProjectHookRules = ["CC-HOOK-PROJECT", "CC-HOOK-SESSIONSTART-PROJECT", "CC-HOOK-DOWNLOAD-EXEC"];

    /// <summary>One entry to remove: the file, the pointer, the entry masked, and how it is matched in a copy.</summary>
    private sealed record Target(ClaudeSettingsDocument Doc, string Pointer, string Display, string Match, FixRemoval Removal);

    /// <summary>"The token is still valid. Change it on bunny.net too, …": the service named from the command's web address when there is one.</summary>
    public static string TokenNote(string? service) =>
        $"The token is still valid. Change it on {service ?? "the service it belongs to"} too, because it was saved in plain text and may be in backups.";

    private static FixOffer AllowRemoval(ClaudeScanModel model, RiskItem item)
    {
        var rules = RuleTargets(model, item.Sources.Where(s => s.Location.Key?.StartsWith("/permissions/allow/", StringComparison.Ordinal) == true)).ToList();
        var whole = rules.Where(t => WholeShellRules.Contains(t.Match)).ToList();
        var picked = whole.Count > 0 ? whole : rules.Where(t => AnyWebsiteRules.Contains(t.Match)).ToList();
        if (picked.Count == 0)
        {
            return FixOffer.No("Only a rule that lets Claude run every command, or reach every website, gets a one-click removal. Narrow the other rules by hand.");
        }

        var everything = whole.Count > 0;
        var title = everything ? "Remove the rule that lets Claude run any command" : "Remove the rule that lets Claude reach any website";
        string[] notes = everything
            ? ["Claude Code will ask before running commands in this folder again, unless another settings file allows them."]
            : ["Claude Code will ask before fetching a website in this folder again."];
        return Removal(model, item, picked, title, notes, token: false);
    }

    private static FixOffer TokenRemoval(ClaudeScanModel model, RiskItem item)
    {
        var picked = RuleTargets(model, item.Sources.Where(s => s.Location.Key?.StartsWith("/permissions/", StringComparison.Ordinal) == true)).ToList();
        if (picked.Count == 0)
        {
            return FixOffer.No("Only a token saved inside an approved command gets a one-click removal. Move this one out of the file by hand, then change it.");
        }

        return Removal(model, item, picked, "Remove the approved command that holds a token", [TokenNote(Services(picked)), NoUndoNote], token: true);
    }

    private static FixOffer HookRemoval(ClaudeScanModel model, RiskItem item)
    {
        var picked = new List<Target>();
        foreach (var source in item.Sources.Where(s => s.Location.Key?.StartsWith("/hooks/", StringComparison.Ordinal) == true))
        {
            var doc = ProjectDocuments(model).FirstOrDefault(d => SamePath(d.Source.Path, source.Location.Path));
            var hook = doc?.Hooks.FirstOrDefault(h => source.Location.Key == h.Key || source.Location.Key!.StartsWith(h.Key + "/", StringComparison.Ordinal));
            if (doc is null || hook is null)
            {
                continue;
            }

            picked.Add(HookTarget(doc, hook));
        }

        if (picked.Count == 0)
        {
            return FixOffer.No("Only a hook in a project's own Claude Code settings gets a one-click removal. Remove this one by hand.");
        }

        var hookEvent = DisplayText.Sanitize(picked[0].Match.Split('|')[0], 40);
        return Removal(model, item, picked, $"Remove the project's {hookEvent} hook", [$"Claude Code won't run this command on {hookEvent} in this folder any more."], token: false);
    }

    /// <summary>The plan for the first file, with every other file and every copy as a fix of its own.</summary>
    private static FixOffer Removal(ClaudeScanModel model, RiskItem item, List<Target> picked, string title, IReadOnlyList<string> notes, bool token)
    {
        var files = picked.GroupBy(t => t.Doc).OrderBy(g => g.Key.Source.Scope == ConfigScope.Local ? 0 : 1).ToList();
        var first = Plan(model, item.RuleId, files[0].Key, [.. files[0]], title, notes, token);
        if (first.Plan is not { } plan)
        {
            return first;
        }

        var copies = new List<FixPlan>();
        foreach (var other in files.Skip(1))
        {
            if (Plan(model, item.RuleId, other.Key, [.. other], title, notes, token).Plan is { } p)
            {
                copies.Add(p);
            }
        }

        // The same entry in each copy of the folder (F8.2a), matched by what it says, never by where it was.
        var wanted = picked.Select(t => t.Match).ToHashSet(StringComparer.Ordinal);
        foreach (var root in item.CopyFolders)
        {
            var copy = model.Projects.FirstOrDefault(p => !p.IsUserHome && SamePath(p.Root, root));
            foreach (var doc in copy?.Documents ?? [])
            {
                var here = Targets(doc).Where(t => wanted.Contains(t.Match)).ToList();
                if (here.Count > 0 && Plan(model, item.RuleId, doc, here, title, notes, token).Plan is { } p)
                {
                    copies.Add(p);
                }
            }
        }

        return new FixOffer(plan with { Copies = copies }, null);
    }

    private static FixOffer Plan(ClaudeScanModel model, string ruleId, ClaudeSettingsDocument doc, List<Target> targets, string title, IReadOnlyList<string> notes, bool token)
    {
        if (doc.Source.Scope is not (ConfigScope.Local or ConfigScope.Project or ConfigScope.User))
        {
            return FixOffer.No("Your organisation sets this, so only your administrator can change it.");
        }

        if (Usable(doc) is { } unusable)
        {
            return unusable;
        }

        // A hook command or a rule can hold a token the item is not about: then it is a token removal too.
        var holdsToken = token || targets.Any(t => model.Secrets.Any(s => SamePath(s.Location.Path, doc.Source.Path)
            && s.Location.Key is { } key && (key == t.Pointer || key.StartsWith(t.Pointer + "/", StringComparison.Ordinal))));

        List<string> all = [.. notes];
        if (holdsToken && !token)
        {
            all.Add(TokenNote(Services(targets)));
            all.Add(NoUndoNote);
        }

        if (doc.Source.Scope == ConfigScope.Project)
        {
            all.Add(SharedNote);
        }

        all.Add(RestartNote);
        return new FixOffer(new FixPlan
        {
            RuleId = ruleId,
            Title = title,
            FilePath = doc.Source.Path,
            Scope = doc.Source.Scope,
            KeyPath = targets[0].Pointer,
            SettingName = string.Join("; ", targets.Select(t => t.Display)),
            Removals = [.. targets.Select(t => t.Removal)],
            Undoable = !holdsToken,
            ExpectedSha256 = doc.Source.ContentSha256!,
            Notes = all,
        }, null);
    }

    /// <summary>The permission rules the sources point at, in the files the scan read.</summary>
    private static IEnumerable<Target> RuleTargets(ClaudeScanModel model, IEnumerable<RiskSource> sources)
    {
        var docs = ProjectDocuments(model).Concat(model.User is { } user ? [user] : []).ToList();
        var seen = new HashSet<(string, string)>();
        foreach (var source in sources)
        {
            var doc = docs.FirstOrDefault(d => SamePath(d.Source.Path, source.Location.Path));
            var rule = doc?.Rules.FirstOrDefault(r => source.Location.Key == r.Key || source.Location.Key!.StartsWith(r.Key + "/", StringComparison.Ordinal));
            if (doc is null || rule is null || !seen.Add((doc.Source.Path.ToUpperInvariant(), rule.Key)))
            {
                continue;
            }

            yield return RuleTarget(doc, rule);
        }
    }

    /// <summary>Every rule and hook in a file, for finding the same entry in a copy.</summary>
    private static IEnumerable<Target> Targets(ClaudeSettingsDocument doc) =>
        doc.Rules.Select(r => RuleTarget(doc, r)).Concat(doc.Hooks.Select(h => HookTarget(doc, h)));

    private static Target RuleTarget(ClaudeSettingsDocument doc, PermissionRule rule)
    {
        var list = rule.List switch { RuleList.Allow => "allow", RuleList.Ask => "ask", _ => "deny" };
        var siblings = doc.Rules.Where(r => r.List == rule.List).OrderBy(r => Index(r.Key)).ToList();
        var at = siblings.FindIndex(r => r.Key == rule.Key);
        string Show(PermissionRule r) => PermissionText.Mask(r.Text, out _);
        var display = $"permissions.{list}: {Show(rule)}";
        var removal = new FixRemoval(rule.Key, display)
        {
            Before = at > 0 ? [Show(siblings[at - 1])] : [],
            After = at >= 0 && at < siblings.Count - 1 ? [Show(siblings[at + 1])] : [],
        };
        return new Target(doc, rule.Key, display, rule.Text.Trim(), removal);
    }

    /// <summary>A hook, or its group when it is the group's only hook, so no empty group is left behind.</summary>
    private static Target HookTarget(ClaudeSettingsDocument doc, HookHandler hook)
    {
        var at = hook.Key.LastIndexOf("/hooks/", StringComparison.Ordinal);
        var group = at > 0 ? hook.Key[..at] : hook.Key;
        var alone = doc.Hooks.Count(h => h.Key.StartsWith(group + "/hooks/", StringComparison.Ordinal)) == 1;
        var what = hook.Command ?? hook.Url ?? hook.McpTool ?? hook.Type;
        var display = $"hooks.{DisplayText.Sanitize(hook.Event, 40)}: {PermissionText.Mask(DisplayText.Sanitize(what, 200), out _)}";
        var pointer = alone ? group : hook.Key;
        return new Target(doc, pointer, display, $"{hook.Event}|{hook.Matcher}|{what}", new FixRemoval(pointer, display));
    }

    private static IEnumerable<ClaudeSettingsDocument> ProjectDocuments(ClaudeScanModel model) =>
        model.Projects.Where(p => !p.IsUserHome).SelectMany(p => p.Documents);

    private static int Index(string pointer) =>
        int.TryParse(pointer[(pointer.LastIndexOf('/') + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var i) ? i : int.MaxValue;

    private static bool SamePath(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>Shared hosting names: a site under one of these is the user's own app, so its whole name is kept.</summary>
    private static readonly string[] HostingSuffixes = ["vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "workers.dev", "github.io", "azurewebsites.net", "onrender.com", "fly.dev", "web.app", "firebaseapp.com"];

    /// <summary>"bunny.net", or "bunny.net and vercel.com" when the removed commands talk to several; null when none names a site.</summary>
    private static string? Services(IEnumerable<Target> targets)
    {
        var names = targets.Select(t => Service(t.Display)).OfType<string>().Distinct(StringComparer.Ordinal).Take(3).ToList();
        return names.Count switch
        {
            0 => null,
            1 => names[0],
            _ => string.Join(", ", names[..^1]) + " and " + names[^1],
        };
    }

    /// <summary>
    /// The site a command talks to, as its registrable name: "api.bunny.net" is "bunny.net". An app on a shared host
    /// keeps its whole name ("myapp.vercel.app"). Null when there is none.
    /// </summary>
    internal static string? Service(string text)
    {
        var match = HostPattern().Match(text);
        if (!match.Success)
        {
            return null;
        }

        var host = match.Groups[1].Value.TrimEnd('.').ToLowerInvariant();
        if (HostingSuffixes.FirstOrDefault(s => host.EndsWith("." + s, StringComparison.Ordinal)) is not null)
        {
            return host;
        }

        var labels = host.Split('.');
        if (labels.Length < 2)
        {
            return null;
        }

        // "example.co.uk": a short second-level label under a two-letter country keeps three labels.
        var keep = labels.Length >= 3 && labels[^1].Length == 2 && labels[^2].Length <= 3 ? 3 : 2;
        return string.Join('.', labels[^keep..]);
    }

    [GeneratedRegex(@"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex HostPattern();
}
