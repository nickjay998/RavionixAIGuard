using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F10: what Watch mode compares from one check to the next. Each agent's level from its main settings, each
/// folder's own level, and the risks the owner asked to hear about: a saved token in an approved command, a rule
/// that allows every command, bypass mode or its skipped warning, and an OpenClaw channel or gateway opened up.
/// Every text is the scan's masked text, masked again; nothing else is copied.
/// </summary>
public sealed record RiskSnapshot(
    IReadOnlyDictionary<AgentKind, SnapshotLevel> Agents,
    IReadOnlyDictionary<string, SnapshotLevel> Folders,
    IReadOnlyDictionary<string, SnapshotRisk> Risks)
{
    /// <summary>The findings that are a risk going up whenever they appear.</summary>
    public static IReadOnlySet<string> WatchedRules { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "CC-MODE-BYPASS", "CC-SKIP-DANGER-PROMPT", "OPENCLAW-CHANNEL-OPEN", "OPENCLAW-GATEWAY-EXPOSED", "OPENCLAW-EXEC-FULL",

        // F27b: what stops Live mode watch: its hook gone, every hook switched off, or managed hooks only.
        "CC-LIVE-MODE-HOOK-MISSING", "CC-LIVE-MODE-ALL-HOOKS-OFF", "CC-LIVE-MODE-MANAGED-ONLY",

        // F27d: the mode lock the user asked AI Guard to watch is no longer in force.
        "CC-MODE-LOCK-GONE",
    };

    public static RiskSnapshot Empty { get; } = new(new Dictionary<AgentKind, SnapshotLevel>(), new Dictionary<string, SnapshotLevel>(), new Dictionary<string, SnapshotRisk>());

    /// <param name="kept">F28 review: what the user keeps on purpose (known, never told about).</param>
    public static RiskSnapshot From(MachineScanResult result, Func<RiskItem, bool>? kept = null)
    {
        ArgumentNullException.ThrowIfNull(result);

        var view = AgentLevels.Build(result);
        var agents = view.Cards.Where(c => !c.NotInstalled)
            .ToDictionary(c => c.Agent, c => new SnapshotLevel(c.Name, c.MainLevel, Masked(c.Why), null));
        var folders = new Dictionary<string, SnapshotLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var card in view.Cards.Where(c => !c.NotInstalled))
        {
            foreach (var folder in card.Folders)
            {
                folders[FolderKey(card.Agent, folder.Path)] = new SnapshotLevel(card.Name, folder.OwnLevel, Masked(folder.Why), folder.Path);
            }
        }

        var risks = new Dictionary<string, SnapshotRisk>(StringComparer.Ordinal);
        // Per place and per folder, so the items are not collapsed across folders (F26).
        foreach (var item in RiskEngine.Build(result, collapse: false).Items)
        {
            var token = item.RuleId.StartsWith("SEC-", StringComparison.Ordinal) && item.Sources.Any(s => s.Location.Key?.StartsWith("/permissions/", StringComparison.Ordinal) == true);
            var wholeShell = item.RuleId == "CC-RULE-ALLOW-PROJECT" && item.Severity == Severity.High;
            if (!token && !wholeShell && !WatchedRules.Contains(item.RuleId))
            {
                continue;
            }

            var isKept = kept?.Invoke(item) == true;
            foreach (var source in item.Sources)
            {
                // One entry per place, so a second place is news even when the first was already known.
                risks.TryAdd(RiskKey(item.RuleId, source), new SnapshotRisk(item.RuleId, Masked(item.Title), Masked(item.WhyItMatters), source.Location.Path, item.Project, item.Severity) { Agent = source.Agent, Kept = isKept });
            }
        }

        return new RiskSnapshot(agents, folders, risks);
    }

    /// <summary>
    /// F28 review: every High finding of a whole scan, whatever its rule, listed or past the limits. Watch's live checks
    /// read settings only, so they keep to <see cref="Risks"/>; this is for a scan that read everything. Each is known by
    /// its masked evidence, not its array index: a changed line is new, and a line that only moved up is not.
    /// <paramref name="kept"/> marks what the user keeps on purpose.
    /// </summary>
    public static IReadOnlyDictionary<string, SnapshotRisk> Highs(MachineScanResult result, Func<RiskItem, bool>? kept = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        var highs = new Dictionary<string, SnapshotRisk>(StringComparer.Ordinal);
        foreach (var item in RiskEngine.Build(result, collapse: false).Items.Where(i => i.Severity == Severity.High))
        {
            var isKept = kept?.Invoke(item) == true;
            foreach (var source in item.Sources.Concat(item.UnlistedPlaces))
            {
                var key = $"{item.RuleId}|{source.Location.Path.ToUpperInvariant()}|{(source.Evidence is { } evidence ? Masked(evidence) : source.Location.Key)}";
                highs.TryAdd(key, new SnapshotRisk(item.RuleId, Masked(item.Title), Masked(item.WhyItMatters), source.Location.Path, item.Project, item.Severity)
                {
                    Agent = source.Agent,
                    Kept = isKept,
                    Stage = StageOf(result, item.RuleId),
                });
            }
        }

        return highs;
    }

    /// <summary>
    /// F28 review: what a scan that read everything has to say, most serious first: <see cref="RisesTo"/>, and every new
    /// High that isn't kept. A High's key is its evidence, in the alert and in "don't tell me again", so a mute is for that
    /// line wherever it moves and never for whatever lands on its index.
    /// </summary>
    public IReadOnlyList<RiskRise> ScanRises(RiskSnapshot after, IReadOnlyDictionary<string, SnapshotRisk> known, IReadOnlyDictionary<string, SnapshotRisk> fresh)
    {
        ArgumentNullException.ThrowIfNull(after);
        ArgumentNullException.ThrowIfNull(known);
        ArgumentNullException.ThrowIfNull(fresh);
        var rises = RisesTo(after, wholeScan: true).ToList();
        rises.AddRange(fresh.Where(h => !h.Value.Kept && !known.ContainsKey(h.Key))
            .Select(h => new RiskRise($"risk|{h.Key}", h.Value.Title, h.Value.Why, AgentLevel.FullControl, h.Value.Project, h.Value.RuleId) { File = h.Value.File }));
        return [.. rises.OrderByDescending(r => Rank(r.Level)).ThenBy(r => r.Key, StringComparer.Ordinal)];
    }

    /// <summary>
    /// F28 review: what is known after a scan. A High this scan didn't find leaves, so it is news if it comes back, unless
    /// the scan had a reason not to see it: outside the folders it read (<paramref name="roots"/>), a stage that stopped, or
    /// a file it couldn't read. When in doubt it leaves: the worst of that is one alert too many.
    /// </summary>
    public static IReadOnlyDictionary<string, SnapshotRisk> JoinHighs(IReadOnlyDictionary<string, SnapshotRisk> known, IReadOnlyDictionary<string, SnapshotRisk> fresh, MachineScanResult result, IReadOnlyCollection<string> roots)
    {
        ArgumentNullException.ThrowIfNull(known);
        ArgumentNullException.ThrowIfNull(fresh);
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(roots);
        var parsed = WatchTargets.ParsedSettings(result);
        var unreadable = result.ClaudeCode.Model.Problems.Select(p => p.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // No files checked is only a stopped stage if the scan says something stopped: it may just have found none.
        var noted = result.ScanNotes.Count > 0;
        var stopped = new HashSet<ScanStage>();
        if (result.AddOnStats is null)
        {
            stopped.Add(ScanStage.AddOns);
        }

        if (result.FakeAppStats is null)
        {
            stopped.Add(ScanStage.FakeApps);
        }

        if (noted && result.SecretFilesChecked.Count == 0)
        {
            stopped.Add(ScanStage.LeakedKeys);
        }

        if (noted && result.ReadableFilesChecked.Count == 0)
        {
            stopped.Add(ScanStage.ReadableKeys);
        }

        bool Unseen(SnapshotRisk r) => !parsed.Contains(r.File)
            && (unreadable.Contains(r.File) || (r.Project is not null && !Inside(r.Project, roots)) || (r.Stage is { } stage && stopped.Contains(stage)));
        return known.Where(r => Unseen(r.Value)).Concat(fresh)
            .GroupBy(r => r.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Last().Value, StringComparer.Ordinal);
    }

    /// <summary>The stage that finds a rule, when it is one a scan can stop or skip.</summary>
    private static ScanStage? StageOf(MachineScanResult result, string ruleId) =>
        result.AddOnFindings.Any(f => f.RuleId == ruleId) ? ScanStage.AddOns
        : result.FakeAppFindings.Any(f => f.RuleId == ruleId) ? ScanStage.FakeApps
        : result.SecretFindings.Any(f => f.RuleId == ruleId) ? ScanStage.LeakedKeys
        : result.ReadableFindings.Any(f => f.RuleId == ruleId) ? ScanStage.ReadableKeys
        : null;

    /// <summary>
    /// The High findings in <see cref="Risks"/> that set a level, and the level each sets. Anything else may sit beside a
    /// level it had no part in, and one of these says nothing about a level higher than its own.
    /// </summary>
    private static readonly Dictionary<string, AgentLevel> LevelRules = new(StringComparer.Ordinal)
    {
        ["CC-MODE-BYPASS"] = AgentLevel.FullControl,
        ["CC-RULE-ALLOW-PROJECT"] = AgentLevel.ALotOfFreedom,
        ["OPENCLAW-EXEC-FULL"] = AgentLevel.FullControl,
    };

    /// <summary>
    /// F28 review: a level rise is quiet only when what sets it is kept: a High in this scope of a rule that sets exactly
    /// this level, and every such High kept. If that can't be shown, it alerts.
    /// </summary>
    private bool KeptSets(AgentLevel level, Func<SnapshotRisk, bool> scope)
    {
        var setters = Risks.Values.Where(r => r.Severity == Severity.High && LevelRules.TryGetValue(r.RuleId, out var sets) && sets == level && scope(r)).ToList();
        return setters.Count > 0 && setters.All(r => r.Kept);
    }

    private static string RiskKey(string ruleId, RiskSource source) => $"{ruleId}|{source.Location.Path.ToUpperInvariant()}|{source.Location.Key}";

    private static bool Inside(string? path, IReadOnlyCollection<string> roots) => path is not null && roots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase)
        && (path.Length == r.Length || path[r.Length] is '\\' or '/'));

    /// <summary>
    /// The snapshot after a check that re-read only <paramref name="roots"/> (null: everything). Folders and risks
    /// outside those roots are kept from this snapshot, so a partial check never makes them look new or gone.
    /// </summary>
    public RiskSnapshot Merge(RiskSnapshot fresh, IReadOnlyCollection<string>? roots)
    {
        ArgumentNullException.ThrowIfNull(fresh);
        if (roots is null)
        {
            return fresh;
        }

        bool UserLevel(SnapshotRisk r) => r.Project is null;

        var folders = Folders.Where(f => !Inside(f.Value.Folder, roots)).Concat(fresh.Folders.Where(f => Inside(f.Value.Folder, roots)))
            .ToDictionary(f => f.Key, f => f.Value, StringComparer.OrdinalIgnoreCase);
        var risks = Risks.Where(r => !UserLevel(r.Value) && !Inside(r.Value.Project, roots))
            .Concat(fresh.Risks.Where(r => UserLevel(r.Value) || Inside(r.Value.Project, roots)))
            .GroupBy(r => r.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First().Value, StringComparer.Ordinal);
        return new RiskSnapshot(fresh.Agents, folders, risks);
    }

    /// <summary>Only what went up, most serious first. A level going down, or a risk going away, is not news.</summary>
    /// <param name="wholeScan">
    /// F28 review: a scan that read everything. It looked further, so a folder not seen before was found, not changed, and
    /// its Highs are compared by <see cref="ScanRises"/>, by evidence.
    /// </param>
    public IReadOnlyList<RiskRise> RisesTo(RiskSnapshot after, bool wholeScan = false)
    {
        ArgumentNullException.ThrowIfNull(after);
        var rises = new List<RiskRise>();

        foreach (var (agent, now) in after.Agents)
        {
            if (Agents.TryGetValue(agent, out var before) && Rank(now.Level) > Rank(before.Level)
                && !after.KeptSets(now.Level, r => r.Agent == agent && r.Project is null))
            {
                rises.Add(new RiskRise($"agent|{agent}", $"{now.Name} is now in {AgentLevels.Label(now.Level)}", now.Why, now.Level, null, null));
            }
        }

        foreach (var (key, now) in after.Folders)
        {
            var known = Folders.TryGetValue(key, out var before);
            var was = known ? Rank(before!.Level) : 0;
            if (Rank(now.Level) > was && now.Level >= AgentLevel.SomeFreedom
                && !after.KeptSets(now.Level, r => string.Equals(r.Project, now.Folder, StringComparison.OrdinalIgnoreCase)))
            {
                var folder = Path.GetFileName(Path.TrimEndingDirectorySeparator(now.Folder!));
                var freedom = AgentLevels.Label(now.Level).ToLowerInvariant();
                rises.Add(new RiskRise($"folder|{key}", wholeScan && !known ? $"{now.Name} has {freedom} in {folder}, found for the first time" : $"{now.Name} now has {freedom} in {folder}", now.Why, now.Level, now.Folder, null));
            }
        }

        foreach (var (key, risk) in after.Risks)
        {
            if (!Risks.ContainsKey(key) && !risk.Kept && !(wholeScan && risk.Severity == Severity.High))
            {
                var level = risk.Severity == Severity.High ? AgentLevel.FullControl : AgentLevel.ALotOfFreedom;
                rises.Add(new RiskRise($"risk|{key}", risk.Title, risk.Why, level, risk.Project, risk.RuleId) { File = risk.File });
            }
        }

        return [.. rises.OrderByDescending(r => Rank(r.Level)).ThenBy(r => r.Key, StringComparer.Ordinal)];
    }

    public static string FolderKey(AgentKind agent, string path) => $"{agent}|{path.ToUpperInvariant()}";

    /// <summary>Asks first is the lowest; "Can't tell" never counts as going up.</summary>
    private static int Rank(AgentLevel level) => level == AgentLevel.CantTell ? 0 : (int)level;

    private static string Masked(string text) => PermissionText.Mask(text, out _);
}

/// <summary>A level as Watch mode remembers it: whose, how much freedom, why in masked words, and for which folder.</summary>
public sealed record SnapshotLevel(string Name, AgentLevel Level, string Why, string? Folder);

/// <summary>One watched risk in one place.</summary>
public sealed record SnapshotRisk(string RuleId, string Title, string Why, string File, string? Project, Severity Severity)
{
    /// <summary>F28 review: the user keeps this finding on purpose, so it is known but never told about.</summary>
    public bool Kept { get; init; }

    /// <summary>F28 review: whose finding it is.</summary>
    public AgentKind? Agent { get; init; }

    /// <summary>F28 review: the scan stage that finds it, when that stage can stop or be skipped.</summary>
    public ScanStage? Stage { get; init; }
}

/// <summary>
/// One thing that went up: a stable <see cref="Key"/> (for "Don't tell me about this again"), the plain title
/// ("Claude Code is now in Full control"), one line of why, and where.
/// </summary>
public sealed record RiskRise(string Key, string Title, string Why, AgentLevel Level, string? Folder, string? RuleId)
{
    public string? File { get; init; }
}
