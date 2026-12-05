using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.Risk;

/// <summary>The overall result for the machine. Ordered so a higher value is more urgent.</summary>
public enum MachineRating
{
    NothingUrgentFound = 0,
    CheckSoon = 1,
    ActNow = 2,
}

/// <summary>
/// The three rating labels and the rule that picks one, in one place so the report, the app and the
/// website say the same thing. "Nothing urgent found" never claims the machine is clean: it is always
/// shown next to the "what this scan can't see" box.
/// </summary>
public static class RatingLabels
{
    public const string ActNow = "Act now";
    public const string CheckSoon = "Check soon";
    public const string NothingUrgentFound = "Nothing urgent found";

    public const string Rule =
        "The overall rating is the worst level among the findings: Act now if any finding is High, Check soon if any is Medium, " +
        "otherwise Nothing urgent found. Info notes never change it. High findings based on inference still count and are marked \"likely\".";

    public static IReadOnlyList<string> All { get; } = [ActNow, CheckSoon, NothingUrgentFound];

    public static string For(MachineRating rating) => rating switch
    {
        MachineRating.ActNow => ActNow,
        MachineRating.CheckSoon => CheckSoon,
        _ => NothingUrgentFound,
    };
}

/// <summary>One place a finding was seen, with the scanner rule that saw it.</summary>
public sealed record RiskSource(FindingLocation Location, AgentKind Agent, string RuleId, string? Evidence);

/// <summary>
/// One thing to tell the user, in plain language: what we found, why it matters and what they can do.
/// Several findings about the same thing (the same rule in one file, or one MCP server seen by several
/// scanners) become one item with every source listed. "What you can do" is advice only: the product
/// never changes a setting (promise 3); the app offers to copy <see cref="CopyPath"/>.
/// </summary>
public sealed record RiskItem(
    string RuleId,
    Severity Severity,
    Confidence Confidence,
    string Title,
    string WhatWeFound,
    string WhyItMatters,
    string WhatYouCanDo,
    IReadOnlyList<RiskSource> Sources,
    IReadOnlyList<string> AlsoFound,
    string CopyPath)
{
    /// <summary>"More detail": technical background for the details pane and the reports, never the preview (F7.1).</summary>
    public string? Background { get; init; }

    /// <summary>F28: places past the listing limits: real, but not in <see cref="Sources"/>. A keep still knows them.</summary>
    public IReadOnlyList<RiskSource> UnlistedPlaces { get; init; } = [];

    /// <summary>F28: places folded out because their folder is a copy. A scan with no list of copies shows them as places.</summary>
    public IReadOnlyList<RiskSource> CopyPlaces { get; init; } = [];

    /// <summary>The project folder the item is about, when it comes from a folder's own files (F8 step 2).</summary>
    public string? Project { get; init; }

    /// <summary>Every agent it is about has only old settings left, so it does nothing now (F8 step 2).</summary>
    public bool ProgramNotInstalled { get; init; }

    /// <summary>Backups and copies of the folder that hold the same thing (F8.2a). Counted once, here.</summary>
    public IReadOnlyList<string> CopyFolders { get; init; } = [];
}

/// <summary>One thing this scan cannot see, generated from the scanner that has the limit.</summary>
public sealed record ScanLimit(string Area, string Text)
{
    /// <summary>F18: what a screen reader says for the row: its words, not the record's own text.</summary>
    public override string ToString() => $"{Area}: {Text}";
}

public sealed record RiskReport(MachineRating Rating, string RatingLabel, string RatingReason, IReadOnlyList<RiskItem> Items, IReadOnlyList<ScanLimit> CannotSee);

/// <summary>Builds the risk report from every scanner's findings (M6).</summary>
public static class RiskEngine
{
    private const int MaxSources = 50;

    private const string McpNote = "Tool servers (MCP) are listed under mcpServers in the agents' own settings.";

    public static RiskReport Build(MachineScanResult result) => Build(result, collapse: true);

    /// <summary>
    /// <paramref name="collapse"/> false keeps one item per folder (F26 off): Watch compares places folder by folder and
    /// names the folder in its alerts.
    /// </summary>
    public static RiskReport Build(MachineScanResult result, bool collapse)
    {
        ArgumentNullException.ThrowIfNull(result);

        // F8.2a: a backup or copy of a project folder is counted once, in its original's item. F26: the same thing in
        // many folders is one item too.
        var folded = Fold(Items(result.AllFindings), result.ProjectSearch.CopyOf);
        var items = collapse ? Collapse(folded) : folded;

        // F8 step 2: an item about agents whose program is gone is marked, not dropped; the settings come back
        // into force if the program does.
        var gone = result.Installs.Where(i => i.State == InstallState.SettingsOnly).Select(i => i.Agent).ToHashSet();
        if (gone.Count > 0)
        {
            items = [.. items.Select(i => i.Sources.Count > 0 && i.Sources.All(s => gone.Contains(s.Agent)) ? i with { ProgramNotInstalled = true } : i)];
        }

        return Report(items, ScanLimits.Default);
    }

    public static RiskReport Build(IEnumerable<Finding> findings, IReadOnlyList<ScanLimit> cannotSee)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(cannotSee);
        return Report(Collapse(Items(findings)), cannotSee);
    }

    /// <summary>
    /// F26: how many items some findings make, counted the way the results page counts them (merged, copies folded,
    /// collapsed): those to check (Medium and up) and those good to know. The scan screen's stage rows use this.
    /// </summary>
    public static (int ToCheck, int GoodToKnow) Tally(IEnumerable<Finding> findings, IReadOnlyDictionary<string, string> copies)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(copies);
        var items = Collapse(Fold(Items(findings), copies));
        return (items.Count(i => i.Severity >= Severity.Medium), items.Count(i => i.Severity < Severity.Medium));
    }

    /// <summary>F26 (Advisor): project-scoped rules shown as one item each, however many folders have them; the variants are inside.</summary>
    public static IReadOnlySet<string> OneItemPerRule { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "CC-PLUGIN-ENABLED-PROJECT", "CC-PROJECT-ADDONS", "CC-HOOK-PROJECT", "CC-ADDDIR-PROJECT", "CC-MODE-BYPASS-PROJECT-IGNORED",
        "VSC-MCP-PROJECT", "VSC-MCP-UNPINNED", "CC-HOOK-SESSIONSTART-PROJECT", "CC-UNKNOWN-KEY", "ACCOUNT-FOLDER-OPEN",
    };

    /// <summary>F26: the one item, per agent, for project allow rules that are only good to know.</summary>
    public const string AllowedInProjectsTitle = "Allowed without asking in your projects";

    private const int MaxCollapsedSources = 500;

    private const int MaxVariants = 5;

    /// <summary>
    /// F26 (Advisor, from the owner's scan: 1,575 findings, 274 different): the same thing in many folders is one item,
    /// "in N folders", with every place still listed and every file still fixed on its own.
    /// <list type="bullet">
    /// <item>Items that are identical (agent, rule, level, title, evidence, what else was found) become one.</item>
    /// <item>The <see cref="OneItemPerRule"/> rules become one item per rule and agent, the different values listed.</item>
    /// <item>Project allow rules that are only good to know become one item per agent, by rule.</item>
    /// <item>A plugin's ordinary hooks become one item per plugin. A hook that matched a dangerous pattern has its own rule
    /// (download-and-run) or a High level, so it stays its own item.</item>
    /// </list>
    /// No level changes: an item is as serious as its most serious part.
    /// </summary>
    internal static List<RiskItem> Collapse(List<RiskItem> items) =>
        [.. items
            .GroupBy(CollapseKey, StringComparer.Ordinal)
            .Select(g => Combine(g.Key, [.. g]))
            .OrderByDescending(i => i.Severity)
            .ThenBy(i => i.Confidence)
            .ThenBy(i => i.Title, StringComparer.Ordinal)];

    private static string CollapseKey(RiskItem item)
    {
        var agents = string.Join(",", item.Sources.Select(s => s.Agent).Distinct().Order());
        if (OneItemPerRule.Contains(item.RuleId))
        {
            return $"rule|{agents}|{item.RuleId}";
        }

        if (item.RuleId == "CC-RULE-ALLOW-PROJECT" && item.Severity < Severity.Medium)
        {
            return $"allowed|{agents}";
        }

        if (item.RuleId == "CC-HOOK-PLUGIN" && item.Severity <= Severity.Medium)
        {
            return $"plugin|{agents}|{PluginFolder(item.CopyPath)}";
        }

        // Only a project folder's items are collapsed as identical: the same setting in your own settings and in a
        // project's means different things and is fixed in a different place, so those stay apart.
        if (item.Project is null)
        {
            return $"own|{item.RuleId}|{item.CopyPath.ToUpperInvariant()}|{item.Title}";
        }

        var evidence = string.Join("\n", item.Sources.Select(s => s.Evidence).OfType<string>().Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));

        // A project's allow rules are titled with the project's name ("app lets Claude…"), so they are compared by the
        // rules themselves.
        return item.RuleId == "CC-RULE-ALLOW-PROJECT"
            ? $"projects|{agents}|{item.Severity}|{item.Confidence}|{evidence}|{string.Join("\n", item.AlsoFound)}"
            : $"same|{agents}|{item.RuleId}|{item.Severity}|{item.Confidence}|{item.Title}|{evidence}|{string.Join("\n", item.AlsoFound)}";
    }

    /// <summary>A plugin's hooks file sits in its "hooks" folder; the plugin is the folder above.</summary>
    private static string PluginFolder(string path)
    {
        var folder = Path.GetDirectoryName(path) ?? path;
        return (string.Equals(Path.GetFileName(folder), "hooks", StringComparison.OrdinalIgnoreCase) ? Path.GetDirectoryName(folder) ?? folder : folder).ToUpperInvariant();
    }

    private static string FolderOf(RiskItem item) => (item.Project ?? Path.GetDirectoryName(item.CopyPath) ?? item.CopyPath).ToUpperInvariant();

    private static RiskItem Combine(string key, List<RiskItem> group)
    {
        if (group.Count == 1)
        {
            return group[0];
        }

        var primary = group.OrderByDescending(i => i.Severity).ThenBy(i => i.Confidence).ThenBy(i => i.Title, StringComparer.Ordinal).First();
        var places = group.SelectMany(i => i.Sources.Concat(i.UnlistedPlaces)).DistinctBy(s => s.Location.ToString(), StringComparer.OrdinalIgnoreCase).ToList();
        var sources = places.Take(MaxCollapsedSources).ToList();
        var folders = group.Select(FolderOf).Distinct(StringComparer.Ordinal).Count();
        var inFolders = folders > 1 ? $"in {folders} folders" : $"in {group.Count} places";
        var variants = sources.Select(s => s.Evidence).OfType<string>()
            .GroupBy(e => e, StringComparer.Ordinal)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.Ordinal)
            .ToList();

        string title, found;
        if (key.StartsWith("allowed|", StringComparison.Ordinal))
        {
            title = AllowedInProjectsTitle;
            found = $"{Plural(variants.Count, "allow rule")} {inFolders}, by rule: {Listed(variants, folders > 1)}";
        }
        else if (key.StartsWith("projects|", StringComparison.Ordinal))
        {
            // "app lets Claude run…" becomes "12 projects let Claude run…".
            var at = primary.Title.IndexOf(" lets ", StringComparison.Ordinal);
            title = at > 0 && folders > 1 ? $"{folders} projects let {primary.Title[(at + 6)..]}" : primary.Title;
            found = $"{title}: {Listed(variants, counts: false)}";
        }
        else if (key.StartsWith("same|", StringComparison.Ordinal))
        {
            title = primary.Title;
            found = primary.WhatWeFound.Contains(" places).", StringComparison.Ordinal) || variants.Count == 0
                ? $"{primary.Title} ({inFolders})."
                : $"{primary.Title} ({inFolders}): {variants[0].Key}";
        }
        else
        {
            title = primary.Title;
            found = variants.Count > 1 ? $"{primary.Title} ({inFolders}). Different values: {Listed(variants, folders > 1)}" : $"{primary.Title} ({inFolders}).";
        }

        return primary with
        {
            Severity = group.Max(i => i.Severity),
            Title = title,
            WhatWeFound = found,
            Sources = sources,
            UnlistedPlaces = [.. places.Skip(MaxCollapsedSources)],
            CopyPlaces = [.. group.SelectMany(i => i.CopyPlaces)],
            AlsoFound = [.. group.SelectMany(i => i.AlsoFound).Distinct(StringComparer.Ordinal)],
            CopyFolders = [.. group.SelectMany(i => i.CopyFolders).Distinct(StringComparer.OrdinalIgnoreCase)],
            ProgramNotInstalled = group.All(i => i.ProgramNotInstalled),
        };

        static string Listed(List<IGrouping<string, string>> values, bool counts)
        {
            var shown = values.Take(MaxVariants).Select(g => counts && g.Count() > 1 ? $"{g.Key} ({g.Count()})" : g.Key);
            var more = values.Count > MaxVariants ? $"; and {values.Count - MaxVariants} more" : string.Empty;
            return string.Join("; ", shown) + more + ".";
        }
    }

    private static string Plural(int n, string word) => n == 1 ? $"1 {word}" : $"{n} {word}s";

    private static List<RiskItem> Items(IEnumerable<Finding> findings) =>
        [.. findings
            .Where(f => f.Severity > Severity.Ok)
            .DistinctBy(f => (f.RuleId, f.Location.Path.ToUpperInvariant(), f.Location.Key, f.Evidence))
            // F26: a plugin's hook that matched a dangerous pattern (a higher level) stays apart from its ordinary hooks.
            .GroupBy(f => f.Subject ?? (f.RuleId == "CC-HOOK-PLUGIN" ? $"{f.RuleId}|{f.Location.Path.ToUpperInvariant()}|{f.Severity}" : $"{f.RuleId}|{f.Location.Path.ToUpperInvariant()}"))
            .Select(Merge)
            .OrderByDescending(i => i.Severity)
            .ThenBy(i => i.Confidence)
            .ThenBy(i => i.Title, StringComparer.Ordinal)];

    /// <summary>
    /// F8.2a: copies fold into the original. A source inside a copy folder is taken out of its item, which then
    /// names the copy instead ("Also in 4 copies"). An item found only in a copy joins the item about the same
    /// rule and the same file in the original; if the original has no such item, it stays, since it is real.
    /// </summary>
    internal static List<RiskItem> Fold(List<RiskItem> items, IReadOnlyDictionary<string, string> copies)
    {
        if (copies.Count == 0)
        {
            return items;
        }

        string? CopyRoot(string path) => copies.Keys
            .Where(root => path.StartsWith(root, StringComparison.OrdinalIgnoreCase) && (path.Length == root.Length || path[root.Length] is '\\' or '/'))
            .OrderByDescending(root => root.Length)
            .FirstOrDefault();

        var kept = new List<RiskItem>();
        var onlyInCopies = new List<(RiskItem Item, List<string> Roots)>();
        foreach (var item in items)
        {
            var roots = item.Sources.Select(s => CopyRoot(s.Location.Path)).ToList();
            var inCopies = roots.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (inCopies.Count == 0)
            {
                kept.Add(item);
            }
            else if (roots.Any(r => r is null))
            {
                // The item now points at the first place outside the copies.
                var rest = item.Sources.Where((_, n) => roots[n] is null).ToList();
                var moved = CopyRoot(item.CopyPath) is not null;
                kept.Add(item with
                {
                    Sources = rest,
                    CopyPlaces = [.. item.CopyPlaces, .. item.Sources.Where((_, n) => roots[n] is not null)],
                    CopyFolders = inCopies,
                    CopyPath = moved ? rest[0].Location.Path : item.CopyPath,
                    Project = item.Project is { } p && copies.TryGetValue(p, out var original) ? original : item.Project,
                });
            }
            else
            {
                onlyInCopies.Add((item, inCopies));
            }
        }

        foreach (var (item, roots) in onlyInCopies)
        {
            var root = CopyRoot(item.CopyPath) ?? roots[0];
            var mapped = copies[root] + item.CopyPath[root.Length..];
            var index = kept.FindIndex(k => k.RuleId == item.RuleId && string.Equals(k.CopyPath, mapped, StringComparison.OrdinalIgnoreCase));
            if (index >= 0)
            {
                kept[index] = kept[index] with
                {
                    CopyFolders = [.. kept[index].CopyFolders.Concat(roots).Distinct(StringComparer.OrdinalIgnoreCase)],
                    CopyPlaces = [.. kept[index].CopyPlaces, .. item.Sources, .. item.UnlistedPlaces, .. item.CopyPlaces],
                };
            }
            else
            {
                kept.Add(item);
            }
        }

        return kept;
    }

    /// <summary>
    /// F28: the report with the same items, rated over those still counted: an item the user kept on purpose stays
    /// listed but no longer decides the rating or its reason.
    /// </summary>
    public static RiskReport Rerate(RiskReport report, Func<RiskItem, bool> counted)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(counted);
        var rated = Report([.. report.Items.Where(counted)], report.CannotSee);
        return rated with { Items = report.Items };
    }

    /// <summary>
    /// F28: what a keep is checked against: one print for each place the item was seen, listed or past the limits, of its
    /// file (whatever the path's casing), its rule and its masked evidence, not its array index, so a line that only moved
    /// is the same line. A title, a summary or a first path changes with how far a scan looked, so none of them goes in: a
    /// scan that sees fewer of the same places gives a subset, and a new place or a changed risky line gives a print the
    /// keep doesn't have. A copy folded out counts by its evidence alone: a new copy of a line the keep saw changes nothing,
    /// and a different line in a copy does. Only masked text goes in, so a print never depends on a full secret.
    /// </summary>
    public static IReadOnlyList<string> KeepPlaces(RiskItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        List<string> places = item.Sources.Count == 0 ? [Print($"{item.RuleId}\n{item.Title}")] : Prints(item.Sources.Concat(item.UnlistedPlaces));
        return [.. places.Concat(EvidencePrints(item.CopyPlaces)).Distinct(StringComparer.Ordinal)];
    }

    /// <summary>
    /// F28: what a keep made now remembers: <see cref="KeepPlaces"/>, the copies folded out, since a later scan with no
    /// list of copies shows those as places of their own, and every line it saw, for the copies of a later scan.
    /// </summary>
    public static IReadOnlyList<string> KeepCover(RiskItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return [.. KeepPlaces(item).Concat(Prints(item.CopyPlaces)).Concat(EvidencePrints(item.Sources.Concat(item.UnlistedPlaces).Concat(item.CopyPlaces))).Distinct(StringComparer.Ordinal)];
    }

    /// <summary>F28 review: a print of each file a keep is about, so it ends only once all of them were read.</summary>
    public static IReadOnlyList<string> KeepFiles(RiskItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return [.. item.Sources.Concat(item.UnlistedPlaces).Concat(item.CopyPlaces).Select(s => FilePrint(s.Location.Path)).Distinct(StringComparer.Ordinal)];
    }

    /// <summary>F28 review: a file by its path, whatever its casing.</summary>
    public static string FilePrint(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return Print(path.ToUpperInvariant());
    }

    private static List<string> Prints(IEnumerable<RiskSource> places) =>
        [.. places.Select(s => Print($"{s.Location.Path.ToUpperInvariant()}\t{s.RuleId}\t{s.Evidence ?? s.Location.Key}")).Distinct(StringComparer.Ordinal)];

    private static IEnumerable<string> EvidencePrints(IEnumerable<RiskSource> places) =>
        places.Select(s => Print($"line\t{s.RuleId}\t{s.Evidence ?? s.Location.Key}"));

    private static string Print(string text) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)))[..16];

    private static RiskReport Report(List<RiskItem> items, IReadOnlyList<ScanLimit> cannotSee)
    {
        var rating = items.Count == 0 ? MachineRating.NothingUrgentFound : items.Max(i => i.Severity) switch
        {
            Severity.High => MachineRating.ActNow,
            Severity.Medium => MachineRating.CheckSoon,
            _ => MachineRating.NothingUrgentFound,
        };

        return new RiskReport(rating, RatingLabels.For(rating), Reason(rating, items), items, cannotSee);
    }

    private static RiskItem Merge(IGrouping<string, Finding> group)
    {
        var members = group.ToList();
        var primary = members.OrderByDescending(f => f.Severity).ThenBy(f => f.Confidence).First();

        var every = members
            .SelectMany(f => new[] { new RiskSource(f.Location, f.Agent, f.RuleId, f.Evidence) }
                .Concat(f.RelatedLocations.Select(l => new RiskSource(l, f.Agent, f.RuleId, null))))
            .DistinctBy(s => s.Location.ToString(), StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => Projects.ProjectFinder.LooksLikeBackup(s.Location.Path))
            .ThenBy(s => s.Location.Path, StringComparer.OrdinalIgnoreCase)
            .ThenBy(s => s.Location.Key, StringComparer.Ordinal)
            .ToList();
        var sources = every.Take(MaxSources).ToList();

        var also = members.Where(f => f.RuleId != primary.RuleId).Select(f => f.Title).Where(t => t != primary.Title).Distinct().ToList();
        var places = sources.Count;
        var found = places > 1
            ? $"{primary.Title} ({places} places)."
            : primary.Evidence is null ? $"{primary.Title}." : $"{primary.Title}: {primary.Evidence}";

        // Users read "tool server"; the agents' own settings say MCP, so the details name it once (F7.1).
        var mcp = new[] { primary.Title, found, primary.Why }.Any(t => t.Contains("tool server", StringComparison.OrdinalIgnoreCase))
            ? McpNote
            : null;
        // F8.2a: a project folder's settings for Claude Code apply once the folder is trusted.
        var trust = primary.Project is not null && primary.Agent == AgentKind.ClaudeCode ? "Applies once you trust this folder in Claude Code." : null;
        var background = string.Join(" ", new[] { primary.Background, mcp, trust }.Where(t => !string.IsNullOrEmpty(t)));
        return new RiskItem(primary.RuleId, members.Max(f => f.Severity), primary.Confidence, primary.Title, found, primary.Why, primary.Fix, sources, also, primary.Location.Path)
        {
            Background = background.Length == 0 ? null : background,
            Project = primary.Project,
            UnlistedPlaces = [.. every.Skip(MaxSources)],
        };
    }

    private static string Reason(MachineRating rating, IReadOnlyList<RiskItem> items)
    {
        if (rating == MachineRating.NothingUrgentFound)
        {
            return "This scan found nothing urgent. That does not prove the PC is safe: read what this scan can't see.";
        }

        var level = rating == MachineRating.ActNow ? Severity.High : Severity.Medium;
        var deciding = items.Where(i => i.Severity == level).ToList();
        // Items with the same title are named once, with a count ("... installer (2)"), most common first.
        var groups = deciding
            .Select(i => i.Confidence == Confidence.Inferred ? $"{i.Title} (likely)" : i.Title)
            .GroupBy(t => t, StringComparer.Ordinal)
            .OrderByDescending(g => g.Count())
            .ToList();
        var named = groups.Take(3).Select(g => g.Count() > 1 ? $"{g.Key} ({g.Count()})" : g.Key).ToList();
        var rest = groups.Skip(3).Sum(g => g.Count());
        var more = rest > 0 ? $" and {rest} more" : string.Empty;
        var one = deciding.Count == 1;
        var what = rating == MachineRating.ActNow ? (one ? "serious finding" : "serious findings") : (one ? "finding worth checking soon" : "findings worth checking soon");
        return $"{RatingLabels.For(rating)}: {deciding.Count} {what}: {string.Join("; ", named)}{more}.";
    }
}
