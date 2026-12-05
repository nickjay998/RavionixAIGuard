using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>What to scan across the whole machine.</summary>
public sealed record MachineScanRequest
{
    public IReadOnlyList<string> ProjectRoots { get; init; } = [];

    /// <summary>F23: the running copy of AI Guard, so the fake-app check never reports it as a fake of itself.</summary>
    public FakeApps.OwnCopy OwnCopy { get; init; } = FakeApps.OwnCopy.None;

    /// <summary>Also scan project folders Claude Code has recorded in ~/.claude.json.</summary>
    public bool IncludeKnownProjects { get; init; }

    /// <summary>The whole-scan ceiling on time and files opened.</summary>
    public ScanBudget Budget { get; init; } = new();

    /// <summary>
    /// F8 step 2: search the fixed local drives for every folder set up for an agent, and scan each one as a
    /// project. Off unless asked for, so a scan of a test tree never walks the real drives.
    /// </summary>
    public bool FindProjects { get; init; }

    public ProjectSearchOptions ProjectSearch { get; init; } = new();

    /// <summary>
    /// F25: Quick, Full or Custom, and where to search. When set it decides the folder search instead of
    /// <see cref="FindProjects"/>: Quick reads only the project folders the AI tools record, Full and Custom walk
    /// <see cref="ScanScope.Plan"/>'s roots.
    /// </summary>
    public ScanScope? Scope { get; init; }

    /// <summary>F25c: the folder search runs on dedicated below-normal threads, one per drive (the app; not tests or the CLI).</summary>
    public bool OwnThreads { get; init; }

    /// <summary>F25c: "Pause scans on battery". Paused time never counts against the scan's limits.</summary>
    public ScanPause? Pause { get; init; }

    /// <summary>
    /// F9: the folder search from the last scan, used again instead of walking the drives (after a fix, only
    /// the settings need reading again). New folders are found by the next full scan.
    /// </summary>
    public ProjectSearchResult? ReuseSearch { get; init; }

    /// <summary>
    /// F10: a Watch check. Only agent settings are read again; add-on content, the fake-app check and the plain-file
    /// secret sweep are skipped, because Watch never compares them.
    /// </summary>
    public bool SettingsOnly { get; init; }

    /// <summary>
    /// F28: with <see cref="ReuseSearch"/>, the folders the AI tools record join it, so a scheduled Quick scan finds new
    /// ones without giving up a wider search. One pass.
    /// </summary>
    public bool AddRecorded { get; init; }

    /// <summary>F28: an older search whose folders join this scan's own, whose walk says what was reached. One pass.</summary>
    public ProjectSearchResult? JoinSearch { get; init; }

    /// <summary>Progress lines for the scan screen, from any thread.</summary>
    public IProgress<ScanProgress>? Progress { get; init; }
}

/// <summary>The whole scan: Claude Code in depth, every other agent, and findings that span agents.</summary>
public sealed record MachineScanResult(
    ClaudeScanResult ClaudeCode,
    IReadOnlyList<AgentReport> Agents,
    IReadOnlyList<Finding> CrossAgentFindings,
    int ProcessesSeen)
{
    /// <summary>Secrets in configs, .env files and profiles, one finding per distinct value with every location.</summary>
    public IReadOnlyList<Finding> SecretFindings { get; init; } = [];

    /// <summary>Content checks of skills, plugins, rules, instruction files and local MCP packages.</summary>
    public IReadOnlyList<Finding> AddOnFindings { get; init; } = [];

    public AddOnScanStats? AddOnStats { get; init; }

    /// <summary>Add-ons found on disk (skills, plugins, rules, extensions, local MCP packages), for the inventory.</summary>
    public IReadOnlyList<AddOnTarget> AddOns { get; init; } = [];

    /// <summary>Notes about the scan itself, such as stopping at the scan budget.</summary>
    public IReadOnlyList<Finding> ScanNotes { get; init; } = [];

    /// <summary>Shortcuts, programs and Store apps that claim an AI brand but are not what they say.</summary>
    public IReadOnlyList<Finding> FakeAppFindings { get; init; } = [];

    /// <summary>Null when the scan ran without a signature verifier (the fake app check was skipped).</summary>
    public FakeAppScanStats? FakeAppStats { get; init; }

    /// <summary>
    /// Where each supported agent is installed, or that only its settings are left (F8). Empty when the scan
    /// did not look (results built by hand in tests).
    /// </summary>
    public IReadOnlyList<AgentInstall> Installs { get; init; } = [];

    /// <summary>AI tools found by their install markers but not checked yet (F8 step 3).</summary>
    public IReadOnlyList<OtherAiTool> OtherTools { get; init; } = [];

    /// <summary>F12: the Windows account the agents run under; null when the scan did not look (tests, the CLI).</summary>
    public Account.AccountFacts? Account { get; init; }

    /// <summary>F12: what the account check found.</summary>
    public IReadOnlyList<Finding> AccountFindings { get; init; } = [];

    /// <summary>The folder search across the drives (F8 step 2); <see cref="ProjectSearchResult.Empty"/> when it did not run.</summary>
    public ProjectSearchResult ProjectSearch { get; init; } = ProjectSearchResult.Empty;

    /// <summary>F25: what this scan covered and what it did not; <see cref="ScanScopeReport.None"/> without a scope.</summary>
    public ScanScopeReport Scope { get; init; } = ScanScopeReport.None;

    /// <summary>Plain files (not agent configs) checked for secrets: .env, shell profiles, package-manager configs.</summary>
    public IReadOnlyList<string> SecretFilesChecked { get; init; } = [];

    /// <summary>F13: keys an agent can read outside settings files (history, sign-in files, SSH keys, chat logs).</summary>
    public IReadOnlyList<Finding> ReadableFindings { get; init; } = [];

    /// <summary>F13.1: per-key findings in ~/.npmrc and ~/.pypirc that are folded into the file's readable finding.</summary>
    public IReadOnlyList<Finding> FoldedSecretFindings { get; init; } = [];

    /// <summary>F13: history, credential and SSH key files the readable-secrets check opened.</summary>
    public IReadOnlyList<string> ReadableFilesChecked { get; init; } = [];

    /// <summary>Every finding, with name-based secret guesses dropped where a pattern already found the value.</summary>
    public IEnumerable<Finding> AllFindings =>
        Ravionix.AIGuard.Core.Secrets.SecretFindings.WithoutDuplicates(SecretFindings.Except(FoldedSecretFindings).Concat(ScanNotes).Concat(AddOnFindings).Concat(FakeAppFindings).Concat(CrossAgentFindings).Concat(AccountFindings).Concat(ReadableFindings).Concat(ClaudeCode.Findings).Concat(Agents.SelectMany(a => a.Findings)))
            .OrderByDescending(f => f.Severity);
}

/// <summary>
/// Runs every agent scanner against one shared, read-only view of the machine. Projects validated by
/// the Claude Code scanner (local, not links, not on the never-read list) are passed to the others.
/// The fake AI app check runs only when a signature verifier is supplied (the native one in the app).
/// </summary>
public sealed class MachineScanner(ScanEnvironment environment, SafeFileReader reader, IPolicyRegistry registry, IProcessSnapshot processes, IFingerprintSalt? salt = null, ISignatureVerifier? signatures = null, TimeProvider? time = null, Account.IAccountProbe? account = null)
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly SecretDetector _secrets = new(SecretRulePack.Embedded, salt ?? FixedFingerprintSalt.Random());
    private readonly ScanEnvironment _environment = environment ?? throw new ArgumentNullException(nameof(environment));
    private readonly SafeFileReader _reader = reader ?? throw new ArgumentNullException(nameof(reader));
    private readonly IPolicyRegistry _registry = registry ?? throw new ArgumentNullException(nameof(registry));
    private readonly IProcessSnapshot _processes = processes ?? throw new ArgumentNullException(nameof(processes));

    public static IReadOnlyList<IAgentScanner> DefaultScanners { get; } =
    [
        new ClaudeDesktopScanner(),
        new CursorScanner(),
        new VsCodeScanner(),
        new CopilotCliScanner(),
        new CodexScanner(),
        new GeminiScanner(),
        .. McpFileAgentScanner.Definitions.Select(d => new McpFileAgentScanner(d)),
        new OpenClawScanner(),
        new LmStudioScanner(),
        new JetBrainsScanner(),
    ];

    public MachineScanResult Scan(MachineScanRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        using var budget = new ScanBudgetTracker(request.Budget ?? new ScanBudget(), _time, _reader, cancellationToken, request.Pause);
        var stopped = new List<string>();

        // The Claude Code stage always runs to the end on the caller's token; later stages stop at the budget.
        var snapshot = _processes.Capture();

        // F17: each stage says when it starts and, once, how it ended (the scan screen's Checks list). F19: findings are
        // reported as they are found where a stage can say so (each project, each app, each add-on), so the counters
        // climb during the scan; the stage's end reports the rest, so what was reported always adds up to its count.
        var progress = request.Progress;
        var streamed = new Dictionary<ScanStage, Dictionary<Severity, int>>();

        // F8 step 2: every folder on the fixed drives that is set up for an agent becomes a project to scan. F25: a Quick
        // scan takes the folders the AI tools record instead, and Full or Custom walk only what "Where to search" allows.
        var started = _time.GetUtcNow();
        var startedAt = _time.GetTimestamp();
        var scope = request.Scope;
        var quick = scope?.Type == ScanType.Quick;
        var plan = scope is null || quick ? null : scope.Plan(_environment.SearchDrives);
        var searching = request.ReuseSearch is null && (scope is not null || request.FindProjects);
        if (searching)
        {
            Begin(ScanStage.ProjectFolders, quick ? "Finding the project folders your AI tools record" : "Looking for project folders");
        }

        var options = request.ProjectSearch ?? new ProjectSearchOptions();
        if (plan is not null)
        {
            options = options with { Roots = plan.Roots, SkipFolders = scope!.SkipFolders, Cloud = scope.Cloud };
        }

        if (request.OwnThreads || request.Pause is not null)
        {
            options = options with { OwnThreads = request.OwnThreads || options.OwnThreads, Pause = request.Pause ?? options.Pause };
        }

        var recorded = (searching && quick) || (request.AddRecorded && scope is not null) ? RecordedProjects.Find(_environment, _reader, scope!, cancellationToken) : null;
        var search = request.ReuseSearch ?? (!searching ? ProjectSearchResult.Empty
            : recorded is not null ? recorded.Search
            : ProjectFinder.Search(_environment, _reader, options, _time, progress, cancellationToken));
        if (request.ReuseSearch is not null && recorded is not null)
        {
            search = search.With(recorded.Search);
        }

        if (request.JoinSearch is { } join)
        {
            search = search.With(join);
        }

        if (!searching && request.ReuseSearch is null)
        {
            Skip(ScanStage.ProjectFolders);
        }
        else
        {
            End(ScanStage.ProjectFolders, search.Projects.Count, [], stoppedEarly: search.Drives.Any(d => d.StoppedEarly is not null));
        }

        List<string> projectRoots = [.. request.ProjectRoots, .. search.Projects.Select(p => p.Root)];
        Begin(ScanStage.ClaudeCode, search.Projects.Count > 0
            ? $"Checking the settings in {search.Projects.Count} project folder{(search.Projects.Count == 1 ? string.Empty : "s")}"
            : "Checking Claude Code");

        var claude = new ClaudeCodeScanner(_environment, _reader, _registry, _secrets)
            .Scan(new ClaudeScanRequest { ProjectRoots = projectRoots, IncludeKnownProjects = request.IncludeKnownProjects, ProjectFound = found => Stream(ScanStage.ClaudeCode, found) }, cancellationToken);
        End(ScanStage.ClaudeCode, null, claude.Findings);

        var projects = claude.Model.Projects.Where(p => !p.IsUserHome).Select(p => p.Root).ToList();
        var context = new AgentScanContext(_environment, _reader, _registry, projects, snapshot, _secrets);

        var reports = new List<AgentReport>();
        Stage(ScanStage.OtherApps, "Checking the other AI apps", "the other AI apps' settings", 0, token =>
        {
            foreach (var scanner in DefaultScanners)
            {
                token.ThrowIfCancellationRequested();
                var report = scanner.Scan(context);
                var redacted = report.Findings.Select(_secrets.Redact).ToList();
                reports.Add(report with { Findings = redacted });
                Stream(ScanStage.OtherApps, redacted);
            }

            return 0;
        }, _ => reports.SelectMany(r => r.Findings));

        var installs = AgentInstalls.Probe(context, claude.Model, reports, search.Programs);
        var otherTools = OtherAiTools.Find(context);
        foreach (var name in installs.Where(i => i.State == InstallState.Installed).Select(i => CrossAgentRules.Display(i.Agent))
            .Concat(otherTools.Select(t => t.Name)).Distinct(StringComparer.Ordinal))
        {
            progress?.Report(new ScanProgress($"Found {name}") { Tool = name });
        }

        // F12: the account agents run under; its checks are reads only (group membership, registry, folder permissions).
        if (account is null)
        {
            Skip(ScanStage.Account);
        }
        else
        {
            Begin(ScanStage.Account, "Checking your Windows account");
        }

        var accountFacts = account?.Read(snapshot, cancellationToken);
        List<Finding> accountFindings = accountFacts is null ? [] : [.. Ravionix.AIGuard.Core.Account.AccountRules.Findings(accountFacts).Select(_secrets.Redact)];
        if (account is not null)
        {
            End(ScanStage.Account, null, accountFindings);
        }

        var claudeServers = claude.Model.ManagedServers
            .Concat(claude.Model.UserServers)
            .Concat(claude.Model.PluginServers)
            .Concat(claude.Model.Projects.SelectMany(p => p.McpFileServers.Concat(p.LocalServers)));

        var allServers = claudeServers.Concat(reports.SelectMany(r => r.Servers)).ToList();
        Begin(ScanStage.ToolServers, "Comparing tool servers across AI apps");
        var cross = CrossAgentRules.Evaluate(allServers, _environment).Select(_secrets.Redact).ToList();
        End(ScanStage.ToolServers, null, cross);

        var addOns = request.SettingsOnly ? SkipWith<AddOnScanResult?>(ScanStage.AddOns, null) : Stage<AddOnScanResult?>(ScanStage.AddOns, "Checking add-ons", "add-on content checks", null, token =>
            new AddOnScanner(_reader, AddOnRulePack.Embedded, _secrets).Scan(AddOnTargets.Collect(claude.Model, context, allServers), found => Stream(ScanStage.AddOns, found), token), r => r?.Findings ?? []);

        var fakes = signatures is null || request.SettingsOnly ? SkipWith<FakeAppScanResult?>(ScanStage.FakeApps, null) : Stage<FakeAppScanResult?>(ScanStage.FakeApps, "Checking for fake AI apps", "the fake AI app check", null, token =>
            new FakeAppScanner(_environment, _reader, _registry, signatures, AiVendorPack.Embedded, _secrets, request.OwnCopy).Scan(token), r => r?.Findings ?? []);

        // F17: leaked keys are put together from AI tools' settings and plain files, so this stage counts all of them.
        var envDenied = claude.Model.AppliedChain.SelectMany(d => d.Rules)
            .Any(r => r.List == RuleList.Deny && r.Text.StartsWith("Read(", StringComparison.Ordinal) && r.Text.Contains(".env", StringComparison.Ordinal));
        List<Finding> Leaked(SecretFiles.Result f) =>
            [.. Ravionix.AIGuard.Core.Secrets.SecretFindings.From(claude.Model.Secrets.Concat(reports.SelectMany(r => r.Secrets)).Concat(f.Secrets), envDenied).Select(_secrets.Redact)];
        var files = request.SettingsOnly ? SkipWith(ScanStage.LeakedKeys, new SecretFiles.Result([], [])) : Stage(ScanStage.LeakedKeys, "Checking for leaked keys", "plain files that may hold secrets (.env, profiles)", new SecretFiles.Result([], []), token =>
        {
            token.ThrowIfCancellationRequested();
            return SecretFiles.Scan(context);
        }, Leaked);
        var secretFindings = Leaked(files);

        // F13: keys an agent can read outside settings files, and whether Claude Code's deny rules stop it.
        var claudeDenies = claude.Model.AppliedChain.SelectMany(d => d.Rules).Where(r => r.List == RuleList.Deny).ToList();
        var readers = installs.Where(i => i.State == InstallState.Installed && i.Agent is not (AgentKind.ClaudeDesktop or AgentKind.LmStudio))
            .Select(i => CrossAgentRules.Display(i.Agent)).Distinct(StringComparer.Ordinal).ToList();
        var readable = request.SettingsOnly ? SkipWith(ScanStage.ReadableKeys, new ReadableSecrets.Result([], [])) : Stage(ScanStage.ReadableKeys, "Checking keys AI tools can read", "files with keys that agents can read (history, sign-ins, SSH keys)", new ReadableSecrets.Result([], []), token =>
            ReadableSecrets.Scan(context, claudeDenies, readers, token), r => ReadableSecrets.Fold([.. r.Findings.Select(_secrets.Redact)], secretFindings).Readable);
        var (readableFindings, folded) = ReadableSecrets.Fold([.. readable.Findings.Select(_secrets.Redact)], secretFindings);

        var result = new MachineScanResult(claude, reports, cross, snapshot.Count)
        {
            SecretFindings = secretFindings,
            ReadableFindings = readableFindings,
            FoldedSecretFindings = folded,
            SecretFilesChecked = files.Checked,
            ReadableFilesChecked = readable.Checked,
            Installs = installs,
            ProjectSearch = search,
            OtherTools = otherTools,
            Account = accountFacts,
            AccountFindings = accountFindings,
            AddOnFindings = addOns?.Findings ?? [],
            AddOnStats = addOns?.Stats,
            AddOns = addOns?.Found ?? [],
            FakeAppFindings = fakes?.Findings ?? [],
            FakeAppStats = fakes?.Stats,
            ScanNotes = [.. budget.Reached is null ? [] : new[] { BudgetNote(budget.Reached, stopped) }, .. SearchNotes(search)],
            Scope = scope is null ? ScanScopeReport.None : ScopeReport(scope, plan, search, recorded?.Left ?? [], started, _time.GetElapsedTime(startedAt)) with { PausedFor = request.Pause?.PausedFor ?? TimeSpan.Zero },
        };

        if (progress is not null)
        {
            // F26: the results' own items, merged and collapsed, so the scan screen ends on the numbers the results show.
            var items = Risk.RiskEngine.Build(result).Items;
            progress.Report(new ScanProgress("Scan complete")
            {
                Totals = new SeverityTotals(items.Count(i => i.Severity == Severity.High), items.Count(i => i.Severity == Severity.Medium), items.Count(i => i.Severity <= Severity.Info)),
            });
        }

        return result;

        // Runs one stage on the budget's token. A budget stop keeps the scan going with what it has;
        // the caller's own Cancel still ends the scan. F17: the stage's findings are reported once, when it ends.
        T Stage<T>(ScanStage stage, string doing, string name, T fallback, Func<CancellationToken, T> run, Func<T, IEnumerable<Finding>> found)
        {
            budget.Check();
            if (budget.Reached is not null)
            {
                stopped.Add(name);
                return SkipWith(stage, fallback);
            }

            Begin(stage, doing);
            try
            {
                var value = run(budget.Token);
                End(stage, null, found(value));
                return value;
            }
            catch (OperationCanceledException) when (budget.Reached is not null && !cancellationToken.IsCancellationRequested)
            {
                stopped.Add(name + " (partly)");
                End(stage, null, found(fallback), stoppedEarly: true);
                return fallback;
            }
        }

        void Begin(ScanStage stage, string doing) =>
            progress?.Report(new ScanProgress(doing + "…") { Stage = stage, State = StageState.Running });

        T SkipWith<T>(ScanStage stage, T value)
        {
            Skip(stage);
            return value;
        }

        void Skip(ScanStage stage) =>
            progress?.Report(new ScanProgress("Skipped") { Stage = stage, State = StageState.Skipped });

        // Findings as they are found: reported now, and remembered by severity so the stage's end doesn't report them twice.
        void Stream(ScanStage stage, IReadOnlyList<Finding> found)
        {
            if (progress is null)
            {
                return;
            }

            var bySeverity = streamed.TryGetValue(stage, out var seen) ? seen : streamed[stage] = [];
            foreach (var f in found)
            {
                bySeverity[f.Severity] = bySeverity.GetValueOrDefault(f.Severity) + 1;
                progress.Report(new ScanProgress(f.Title) { Stage = stage, Found = new FoundItem(f.Title, f.Severity) });
            }
        }

        // The findings not reported yet, then the stage's one final count: folders for the folder search, else its items
        // to check and good to know, counted as the results page counts them (F26).
        void End(ScanStage stage, int? folders, IEnumerable<Finding> findings, bool stoppedEarly = false)
        {
            var list = findings.ToList();
            if (progress is null)
            {
                return;
            }

            var seen = streamed.GetValueOrDefault(stage) ?? [];
            foreach (var group in list.GroupBy(f => f.Severity))
            {
                foreach (var f in group.Skip(seen.GetValueOrDefault(group.Key)))
                {
                    progress.Report(new ScanProgress(f.Title) { Stage = stage, Found = new FoundItem(f.Title, f.Severity) });
                }
            }

            var tally = folders is null ? Risk.RiskEngine.Tally(list, search.CopyOf) : default;
            progress.Report(new ScanProgress(stoppedEarly ? "Stopped early" : "Done")
            {
                Stage = stage,
                State = stoppedEarly ? StageState.StoppedEarly : StageState.Done,
                Count = folders ?? tally.ToCheck,
                GoodToKnow = folders is null ? tally.GoodToKnow : null,
            });
        }
    }

    /// <summary>
    /// F25: what the scan searched and what it did not, in the words the results header and the report use. Cloud
    /// folders the walk passed over are named here as well as in the scan notes.
    /// </summary>
    internal static ScanScopeReport ScopeReport(ScanScope scope, SearchPlan? plan, ProjectSearchResult search, IReadOnlyList<NotSearched> recordedLeft, DateTimeOffset started, TimeSpan duration)
    {
        var count = search.Projects.Count;
        var folders = $"{count} project folder{(count == 1 ? string.Empty : "s")}";
        // F25c2: a drive pulled out during the search is named as not searched; what was found before stays.
        var removed = search.Drives.Where(d => d.Removed).Select(d => d.Drive).ToHashSet(StringComparer.OrdinalIgnoreCase);
        List<string> searched = scope.Type == ScanType.Quick
            ? ["Your AI tools' own settings", $"{folders} your AI tools record"]
            : ["Your AI tools' own settings", .. (plan?.Roots ?? []).Select(Path.TrimEndingDirectorySeparator).Where(r => !removed.Contains(r))];
        List<NotSearched> left = [.. (plan ?? scope.Plan([])).Left, .. recordedLeft, .. removed.Select(r => new NotSearched(r, "Removed during the scan, so only part of it was searched."))];

        foreach (var cloud in search.Drives.SelectMany(d => d.CloudFolders).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            left.Add(new NotSearched(cloud, scope.Cloud == CloudFolderMode.Skip
                ? "A cloud folder. Cloud folders are set to Skip in Where to search."
                : "A cloud folder that could not be told apart from a link, so it was not entered."));
        }

        return new ScanScopeReport(scope.Type, started, duration, searched, left);
    }

    /// <summary>The folder search's own limits, so nothing it passed over goes unsaid (F8 step 2).</summary>
    private static IEnumerable<Finding> SearchNotes(ProjectSearchResult search)
    {
        foreach (var drive in search.Drives.Where(d => d.StoppedEarly is not null))
        {
            yield return new Finding
            {
                RuleId = "SCAN-FOLDER-SEARCH-STOPPED",
                Agent = AgentKind.Workstation,
                Severity = Severity.Info,
                Title = $"The folder search stopped early on {drive.Drive}",
                Location = new FindingLocation(drive.Drive),
                Evidence = $"Stopped at {drive.StoppedEarly}, after {drive.Entries:N0} files and folders and {drive.Folders} project folders.",
                Why = $"To keep the scan quick, the search for project folders has limits. It reached {drive.StoppedEarly} on {drive.Drive}, so folders it had not reached yet were not checked.",
                Fix = "Scan again to check the rest. If this repeats, the drive may hold more folders than the search allows for.",
                Confidence = Confidence.Certain,
            };
        }

        foreach (var folder in search.Drives.SelectMany(d => d.NotDownloaded))
        {
            yield return new Finding
            {
                RuleId = "SCAN-FOLDER-NOT-DOWNLOADED",
                Agent = AgentKind.Workstation,
                Severity = Severity.Info,
                Title = "In OneDrive, not downloaded, so not checked",
                Location = new FindingLocation(folder),
                Why = "This folder is kept online by OneDrive and is not on this PC. Looking inside would download it, and this app never touches the network.",
                Fix = "To check it, choose \"Always keep on this device\" for the folder in OneDrive, then scan again.",
                Confidence = Confidence.Certain,
            };
        }

        foreach (var cloud in search.Drives.SelectMany(d => d.CloudFolders))
        {
            yield return new Finding
            {
                RuleId = "SCAN-FOLDER-SEARCH-CLOUD",
                Agent = AgentKind.Workstation,
                Severity = Severity.Info,
                Title = "A OneDrive folder was not searched",
                Location = new FindingLocation(cloud),
                Why = "Files in OneDrive can be online-only, and opening one can download it. This app never touches the network, so it does not look inside, and project folders kept there are not checked.",
                Fix = "To check a project kept in OneDrive, keep a copy of it in a local folder.",
                Confidence = Confidence.Certain,
            };
        }
    }

    private static Finding BudgetNote(string reached, IReadOnlyList<string> stopped) => new()
    {
        RuleId = "SCAN-NOT-FULLY-INSPECTED",
        Agent = AgentKind.Workstation,
        Severity = Severity.Info,
        Title = "The scan stopped early and did not inspect everything",
        Location = new FindingLocation("(this scan)"),
        Evidence = $"Stopped at {reached}.",
        Why = "To stay quick and safe on a PC with a very large number of files, a scan has a ceiling on time and files opened. "
            + $"It was reached, so these parts were not checked or only partly checked: {string.Join("; ", stopped)}. Everything listed above was found before that.",
        Fix = "Run the scan again; if this repeats, scan fewer project folders at a time.",
        Confidence = Confidence.Certain,
    };
}

/// <summary>Rules that only make sense across agents.</summary>
public static class CrossAgentRules
{
    /// <summary>Dot-folders that legitimately hold tool code: extension and package-manager folders.</summary>
    private static readonly HashSet<string> KnownToolFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vscode", ".vscode-insiders", ".cursor", ".windsurf", ".npm", ".nvm", ".pnpm-store", ".bun", ".deno",
        ".cargo", ".rustup", ".dotnet", ".pyenv", ".venv", ".claude", ".codex", ".gemini", ".continue", ".cline",
    };

    private static readonly string[] ScriptExtensions = [".js", ".mjs", ".cjs", ".ts", ".py", ".ps1", ".bat", ".cmd", ".vbs", ".sh", ".exe"];

    public static IReadOnlyList<Finding> Evaluate(IReadOnlyList<McpServer> servers, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(environment);

        var findings = new List<Finding>();

        foreach (var group in servers.Where(s => !s.Disabled).GroupBy(s => s.Identity))
        {
            var agents = group.Select(s => s.Agent).Distinct().ToList();
            if (agents.Count < 3)
            {
                continue;
            }

            var first = group.First();
            var analysis = CommandPatterns.Analyze(first.Command, first.Args);
            var oddScript = OddScriptLocation(first, environment);
            var planted = analysis.DownloadAndRun || oddScript is not null;
            var names = string.Join(", ", agents.Select(Display));

            findings.Add(new Finding
            {
                RuleId = planted ? "X-MCP-PLANTED" : "X-MCP-SHARED",
                Agent = AgentKind.CrossAgent,
                Severity = planted ? Severity.High : Severity.Info,
                Title = planted
                    ? $"The same suspicious tool server is set up in {agents.Count} AI apps"
                    : $"The same tool server is set up in {agents.Count} AI apps",
                Location = first.Location,
                RelatedLocations = group.Skip(1).Select(s => s.Location).ToList(),
                Subject = Finding.SubjectFor("mcp", group.Key),
                Evidence = DisplayText.Sanitize($"{first.Name}: {first.CommandLine}  [{names}]"),
                Why = planted
                    ? $"One server definition appears in {names}. The SANDWORM_MODE worm plants one rogue tool server into every AI assistant config it finds, and this one "
                        + (analysis.DownloadAndRun ? analysis.DownloadAndRunWhat : $"runs a script from an unusual place ({oddScript})")
                        + ". Check whether you added it yourself, in every one of these apps."
                    : $"One server definition appears in {names}. That is normal if you added it to each app; if you did not, find out how it got there.",
                Fix = planted
                    ? "If you did not add it, remove it from every file listed, then look for what changed them (a recently installed npm package is the usual cause)."
                    : "Nothing to do if you recognise it.",
                Confidence = planted ? Confidence.Inferred : Confidence.Certain,
                Guard = planted ? new GuardHint(GuardKind.RemoveEntry, $"Remove tool server \"{first.Name}\" from every listed file") : null,
            });
        }

        return findings;
    }

    /// <summary>A script run from a hidden folder in the profile or a temp folder, where installers do not put servers.</summary>
    internal static string? OddScriptLocation(McpServer server, ScanEnvironment environment) =>
        OddScriptLocation(server, environment.UserProfile);

    internal static string? OddScriptLocation(McpServer server, string? userProfile)
    {
        foreach (var token in new[] { server.Command }.Concat(server.Args))
        {
            if (string.IsNullOrWhiteSpace(token) || !ScriptExtensions.Any(e => token.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var path = token.Trim('"', '\'').Replace('/', '\\');
            if (path.StartsWith("~\\", StringComparison.Ordinal) && userProfile is not null)
            {
                path = Path.Combine(userProfile, path[2..]);
            }

            if (!path.Contains('\\', StringComparison.Ordinal))
            {
                continue;
            }

            if (path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\tmp\", StringComparison.OrdinalIgnoreCase))
            {
                return DisplayText.Sanitize(token, 256);
            }

            var segments = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Any(s => s.StartsWith('.') && s is not ("." or "..") && !KnownToolFolders.Contains(s)))
            {
                return DisplayText.Sanitize(token, 256);
            }
        }

        return null;
    }

    public static string Display(AgentKind agent) => agent switch
    {
        AgentKind.ClaudeCode => "Claude Code",
        AgentKind.ClaudeDesktop => "Claude Desktop",
        AgentKind.Cursor => "Cursor",
        AgentKind.VsCodeCopilot => "VS Code",
        AgentKind.CopilotCli => "Copilot CLI",
        AgentKind.Codex => "Codex",
        AgentKind.GeminiCli => "Gemini CLI",
        AgentKind.Windsurf => "Windsurf",
        AgentKind.Cline => "Cline",
        AgentKind.RooCode => "Roo Code",
        AgentKind.Continue => "Continue",
        AgentKind.OpenClaw => "OpenClaw",
        AgentKind.LmStudio => "LM Studio",
        AgentKind.JetBrains => "JetBrains AI",
        AgentKind.WindowsAccount => Account.AccountRules.Name,
        _ => agent.ToString(),
    };
}
