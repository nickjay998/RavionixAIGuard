using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// The reviewer's F28 review of 0790b02. A scheduled scan never narrows a wider one and never moves Watch's baseline
/// without comparing; Apply all the rest does what the list says (the last re-read, what was skipped, what can't be
/// undone, the copies); and a keep survives a narrower view.
/// </summary>
public sealed class ScanReviewTests : IDisposable
{
    private const string Risky = "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"},\n  \"skipDangerousModePermissionPrompt\": true\n}\n";

    private const string WholeShell = "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}";

    private static readonly DateTimeOffset T0 = new(2026, 10, 14, 12, 1, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();
    private readonly Check _check = new();
    private readonly MemoryWatchSettings _settings = new();
    private readonly ScheduleTests.Clock _clock = new(T0);

    public ScanReviewTests()
    {
        _tree.InstallProgram(AgentKind.ClaudeCode);
        _settings.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = T0.AddDays(-1) } });
    }

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private static string Local(string project) => Path.Combine(project, ".claude", "settings.local.json");

    private MainViewModel Model(IScanService scanner, IConfirmService? confirm = null, IPowerSource? power = null) => new(
        scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock,
        confirm is null ? null : new SettingsFixService(_tree.Environment, _clock), confirm,
        new WatchViewModel(_settings, _clock, check: _check), power: power);

    // ---- A1. A scheduled scan never narrows a wider one ----------------------------------------------

    [Fact]
    public async Task AScheduledQuickScanKeepsWhatTheFullScanFoundAndItsRefreshesToo()
    {
        var project = _tree.Project("only-full-finds-this");
        _tree.Write(Local(project), WholeShell);
        var scanner = new Wide(_tree, project);
        var vm = Model(scanner);
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);
        vm.Items.ShouldContain(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");

        _clock.Now += TimeSpan.FromDays(1);
        await vm.CheckScheduleAsync(inFront: false);

        scanner.Scopes.Select(s => s.Type).ShouldBe([ScanType.Full], "one pass, not the whole list of checks twice");
        scanner.Refreshes.ShouldHaveSingleItem("and recorded folders are looked up in that pass");
        vm.Items.ShouldContain(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", customMessage: "a Full-only finding stays");
        vm.LastResult!.ProjectSearch.Projects.ShouldContain(p => p.Root == project);
        scanner.Refreshes[0].Type.ShouldBe(ScanType.Full, "the results still say how far they reach");

        vm.ReleaseForTray();
        await vm.RestoreFromTrayAsync();
        vm.Items.ShouldContain(i => i.RuleId == "CC-RULE-ALLOW-PROJECT", customMessage: "later refreshes read the wide search");
    }

    [Fact]
    public async Task AScheduledScanThatStopsInFrontLeavesTheResultsUp()
    {
        _tree.Write(UserSettings, Risky);
        var scanner = new Wide(_tree);
        var vm = Model(scanner);
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);
        var shown = vm.Items.Count;

        scanner.Stop = true;
        _clock.Now += TimeSpan.FromDays(1);
        await vm.CheckScheduleAsync(inFront: true);

        vm.Status.ShouldStartWith("The scan stopped unexpectedly");
        vm.Items.Count.ShouldBe(shown, "results stay until a scan the user started replaces them");
    }

    [Fact]
    public async Task AScheduledFullAfterACustomScanKeepsTheWalksLimitsAndTheCustomFolders()
    {
        var custom = _tree.Project("custom-only");
        _tree.Write(Local(custom), WholeShell);
        var scanner = new Wide(_tree, custom);
        _settings.Save(_settings.Load() with { Schedule = _settings.Load().Schedule with { Type = ScanType.Full } });
        var vm = Model(scanner);
        await vm.ScanDrivesAsync([_tree.Home]);
        vm.SeeResultsCommand.Execute(null);

        scanner.Roots = [];
        _clock.Now += TimeSpan.FromDays(1);
        await vm.CheckScheduleAsync(inFront: false);

        scanner.Joined.ShouldHaveSingleItem("one walk, no second pass").Projects.ShouldContain(p => p.Root == custom);
        vm.Items.ShouldContain(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");
        scanner.Rescans.ShouldBeEmpty();
    }

    [Fact]
    public void AddingRecordedFoldersToASearchKeepsItsWalkAndReadsThemOnce()
    {
        var walked = _tree.Project("walked");
        var recorded = _tree.Project("recorded");
        _tree.Write(Path.Combine(_tree.Home, ".claude.json"), $"{{\"projects\": {{\"{recorded.Replace("\\", "/", StringComparison.Ordinal)}\": {{}}}}}}");
        var stop = new DriveSearch(@"D:\", 1, 1, TimeSpan.Zero, "time");
        var search = new ProjectSearchResult([new FoundProject(walked, ProjectMarkers.None, "1")], [], [stop]);
        var stages = new List<string>();

        var result = new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot(_tree.Processes), signatures: _tree.Signatures).Scan(
            new MachineScanRequest { Scope = ScanScope.Full, ReuseSearch = search, AddRecorded = true, Progress = new Inline<ScanProgress>(p => stages.Add(p.Text)) });

        result.ProjectSearch.Projects.Select(p => p.Root).ShouldBe([walked, recorded], ignoreOrder: true);
        result.ProjectSearch.Drives.ShouldBe([stop], "a stopped walk is never lost");
        stages.Count(s => s == "Checking add-ons").ShouldBeLessThanOrEqualTo(1);
    }

    [Fact]
    public void AScanJoinedToAnOlderSearchKeepsItsOwnWalk()
    {
        var older = _tree.Project("older");
        var search = new ProjectSearchResult([new FoundProject(older, ProjectMarkers.None, "1")], [], [new DriveSearch(@"Z:\", 1, 1, TimeSpan.Zero, "old")]);

        var result = new MachineScanner(_tree.Environment, _tree.Reader(), _tree.Registry, new FakeProcessSnapshot(_tree.Processes), signatures: _tree.Signatures).Scan(
            new MachineScanRequest { Scope = ScanScope.Full, JoinSearch = search });

        result.ProjectSearch.Projects.ShouldContain(p => p.Root == older);
        result.ProjectSearch.Drives.ShouldNotContain(d => d.StoppedEarly == "old", "this scan's walk says what was reached");
    }

    // ---- B. Fix and Keep do what the user chose ------------------------------------------------------

    [Fact]
    public async Task AFullScanThatCouldNotParseTheFileLeavesTheKeep()
    {
        _tree.Write(UserSettings, Risky);
        var vm = Model(new Wide(_tree));
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.First(i => i.RuleId == "CC-MODE-BYPASS"));

        _tree.Write(UserSettings, "{\"permissions\": ");
        await vm.ScanAsync();

        _settings.Load().Kept.ShouldNotBeEmpty("a file that can't be parsed proves nothing");
    }

    [Fact]
    public async Task AKeepAcrossTwoFilesStaysUntilBothWereReadAndTheFindingIsGone()
    {
        var a = _tree.Project("alpha");
        var b = _tree.Project("beta");
        _tree.Write(Local(a), WholeShell);
        _tree.Write(Local(b), WholeShell);
        var vm = Model(new Wide(_tree, a, b));
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT"));

        const string Clean = "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}";
        _tree.Write(Local(a), Clean);
        _tree.Write(Local(b), "{\"permissions\": ");
        await vm.ScanAsync();
        _settings.Load().Kept.ShouldNotBeEmpty("the other file couldn't be read");

        _tree.Write(Local(b), Clean);
        await vm.ScanAsync();
        _settings.Load().Kept.ShouldBeEmpty("both read and it is gone");
    }

    [Fact]
    public async Task AFullScanThatDidNotReachTheFolderLeavesTheKeep()
    {
        var project = _tree.Project("on-a-usb-drive");
        _tree.Write(Local(project), WholeShell);
        var scanner = new Wide(_tree, project);
        var vm = Model(scanner);
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT"));

        scanner.Roots = [];
        await vm.ScanAsync();

        _settings.Load().Kept.ShouldNotBeEmpty("a drive unplugged proves nothing");
    }

    [Fact]
    public async Task AKeepAfterAFullScanSurvivesARestartAndAQuickScanThatSeesTheCopies()
    {
        var original = _tree.Project("shop");
        var copy = _tree.Project("shop - Copy");
        _tree.Write(Local(original), WholeShell);
        _tree.Write(Local(copy), WholeShell);
        var scanner = new Wide(_tree, original, copy) { CopyOf = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [copy] = original } };
        var vm = Model(scanner);
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        var item = vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");
        item.CopyFolders.ShouldNotBeEmpty();
        await vm.KeepAsync(item);

        var restarted = Model(new Wide(_tree, original, copy) { QuickSeesAll = true });
        await restarted.ScanAsync();

        restarted.Items.Where(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").ShouldAllBe(i => i.IsKept, "a copy is not a new place");
    }

    [Fact]
    public async Task ADifferentLineInACopyIsNotHiddenUnderAKeptOriginal()
    {
        var original = _tree.Project("shop");
        var copy = _tree.Project("shop - Copy");
        _tree.Write(Local(original), WholeShell);
        _tree.Write(Local(copy), WholeShell);
        var copies = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [copy] = original };
        var vm = Model(new Wide(_tree, original, copy) { CopyOf = copies });
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT"));

        _tree.Write(Local(copy), "{\"permissions\": {\"allow\": [\"Bash(rm *)\"]}}");
        await vm.ScanAsync();

        vm.Items.Where(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").ShouldContain(i => !i.IsKept, "the keep never saw that line");
    }

    [Fact]
    public async Task ACopyOfTheSameLineInANewFolderLeavesTheKeep()
    {
        var original = _tree.Project("shop");
        var copy = _tree.Project("shop - Copy");
        var another = _tree.Project("shop - Copy 2");
        _tree.Write(Local(original), WholeShell);
        _tree.Write(Local(copy), WholeShell);
        _tree.Write(Local(another), WholeShell);
        var vm = Model(new Wide(_tree, original, copy) { CopyOf = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [copy] = original } });
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT"));

        var later = Model(new Wide(_tree, original, copy, another) { CopyOf = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [copy] = original, [another] = original } });
        later.Scope.Type = ScanType.Full;
        await later.ScanAsync();

        later.Items.Where(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").ShouldAllBe(i => i.IsKept);
    }

    [Fact]
    public void APlaceBeyondTheListingLimitIsStillKnownToTheKeep()
    {
        var places = Enumerable.Range(0, 60).Select(i => $"\"Bash(tool{i})\"");
        _tree.Write(UserSettings, $"{{\"permissions\": {{\"allow\": [{string.Join(", ", places)}]}}}}");
        var findings = Enumerable.Range(0, 60).Select(i => new Finding
        {
            RuleId = "R",
            Agent = AgentKind.ClaudeCode,
            Severity = Severity.High,
            Title = "T",
            Location = new FindingLocation(UserSettings, $"/permissions/allow/{i}"),
            Why = "why",
            Fix = "fix",
        });

        var item = Ravionix.AIGuard.Core.Risk.RiskEngine.Build(findings, []).Items.ShouldHaveSingleItem();

        item.Sources.Count.ShouldBe(50);
        Ravionix.AIGuard.Core.Risk.RiskEngine.KeepPlaces(item).Count.ShouldBe(60, "fifty are listed; all sixty were seen");
    }

    [Fact]
    public async Task TickingACopiesBoxTicksItsRowAndUntickingTheRowClearsIt()
    {
        var a = _tree.Project("alpha");
        var b = _tree.Project("beta");
        var token = new FakeSecrets(seed: 31).GitHub();
        var rule = $"{{\"permissions\": {{\"allow\": [\"Bash(curl -H 'Authorization: Bearer {token}' https://example.test)\"]}}}}";
        _tree.Write(Local(a), rule);
        _tree.Write(Local(b), rule);
        _tree.Write(UserSettings, Risky);
        var confirm = new Confirming
        {
            Answer = _ => Step.Rest,
            OnBatch = batch =>
            {
                var row = batch.Rows.Single(r => r.HasCopies);
                row.Apply.ShouldBeFalse("a token removal waits for the user");
                row.AlsoCopies = true;
                row.Apply.ShouldBeTrue("the box must do what it says");
            },
        };
        var vm = Model(new Wide(_tree, a, b), confirm);
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();

        await vm.FixAllAsync();

        File.ReadAllText(Local(a)).ShouldNotContain("Authorization");
        File.ReadAllText(Local(b)).ShouldNotContain("Authorization");
    }

    [Fact]
    public async Task AFileChangedAsACopyDuringTheWalkIsReadBeforeItsOwnFix()
    {
        var a = _tree.Project("alpha");
        var b = _tree.Project("beta");
        var token = new FakeSecrets(seed: 32).GitHub();
        _tree.Write(Local(a), WholeShell);
        _tree.Write(Local(b), $"{{\"permissions\": {{\"allow\": [\"Bash(*)\", \"Bash(curl -H 'Authorization: Bearer {token}' https://example.test)\"]}}}}");
        var confirm = new Confirming { OnPreview = p => p.AlsoCopies = true };
        var vm = Model(new Wide(_tree, a, b), confirm);
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();

        await vm.FixAllAsync();

        File.ReadAllText(Local(b)).ShouldNotContain("Bash(*)");
        File.ReadAllText(Local(b)).ShouldNotContain("Authorization", customMessage: "not refused as changed since the scan");
    }

    // ---- C. Busy, cancelling and the robot -----------------------------------------------------------

    [Fact]
    public async Task CancelIsOfferedOnlyWhileThereAreResultsToFallBackOn()
    {
        _tree.Write(UserSettings, Risky);
        var scanner = new Wide(_tree);
        var vm = Model(scanner);
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);

        scanner.Hold = true;
        _clock.Now += TimeSpan.FromDays(1);
        var scheduled = vm.CheckScheduleAsync(inFront: false);
        await scanner.Started.Task.WaitAsync(TimeSpan.FromSeconds(30));
        vm.CanCancelQuiet.ShouldBeTrue("the results are still up");
        vm.CancelCommand.Execute(null);
        await scheduled;

        scanner.Started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.ReleaseForTray();
        var restore = vm.RestoreFromTrayAsync();
        await scanner.Started.Task.WaitAsync(TimeSpan.FromSeconds(30));
        vm.CanCancelQuiet.ShouldBeFalse("nothing is left behind it: cancelling would leave an empty window");
        scanner.Hold = false;
        scanner.Let();
        await restore;
    }

    [Fact]
    public async Task AScheduledScanFromTheTrayCanBeCancelled()
    {
        _tree.Write(UserSettings, Risky);
        var scanner = new Wide(_tree);
        var vm = Model(scanner);
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);
        vm.ReleaseForTray();

        scanner.Hold = true;
        _clock.Now += TimeSpan.FromDays(1);
        var scan = vm.CheckScheduleAsync(inFront: false);
        await scanner.Started.Task.WaitAsync(TimeSpan.FromSeconds(30));

        vm.CanCancelQuiet.ShouldBeTrue("only the refresh on the way back has no way out");
        vm.CancelCommand.Execute(null);
        await scan;
    }

    [Fact]
    public async Task AScanThatFailsWithTheResultsLetGoGoesBackToTheStartView()
    {
        _tree.Write(UserSettings, Risky);
        var scanner = new Wide(_tree);
        var vm = Model(scanner);
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);
        vm.ReleaseForTray();

        scanner.Stop = true;
        _clock.Now += TimeSpan.FromDays(1);
        await vm.CheckScheduleAsync(inFront: false);

        vm.HasResult.ShouldBeFalse("no rating over an empty window");
        vm.ShowStart.ShouldBeTrue();
    }

    [Fact]
    public async Task TheWalkReadsAFileChangedBeforeItsOtherPlaceIsRemoved()
    {
        // The first fix changes beta. The second has its own file in alpha and its other place in beta.
        var alpha = _tree.Project("alpha");
        var beta = _tree.Project("beta");
        var gamma = _tree.Project("gamma");
        var token = new FakeSecrets(seed: 33).GitHub();
        var withToken = $"\"Bash(curl -H 'Authorization: Bearer {token}' https://example.test)\"";
        _tree.Write(Local(alpha), $"{{\"permissions\": {{\"allow\": [{withToken}]}}}}");
        _tree.Write(Local(beta), $"{{\"permissions\": {{\"allow\": [\"Bash(*)\", {withToken}]}}}}");
        _tree.Write(Local(gamma), WholeShell);
        var confirm = new Confirming { OnPreview = p => p.AlsoCopies = p.RuleId.StartsWith("SEC-", StringComparison.Ordinal) };
        var vm = Model(new Wide(_tree, alpha, beta, gamma), confirm);
        vm.Scope.Type = ScanType.Full;
        await vm.ScanAsync();

        await vm.FixAllAsync();

        confirm.Previews.Select(p => p.RuleId).First().ShouldBe("CC-RULE-ALLOW-PROJECT", "beta changes first");
        File.ReadAllText(Local(alpha)).ShouldNotContain("Authorization");
        File.ReadAllText(Local(beta)).ShouldNotContain("Authorization", customMessage: "its other place wasn't refused as changed");
    }

    [Fact]
    public async Task AScheduledScanWaitsWhileADialogIsOpen()
    {
        var scanner = new Wide(_tree);
        var vm = Model(scanner);

        await vm.CheckScheduleAsync(inFront: false, dialogOpen: true);

        scanner.Scopes.ShouldBeEmpty();
        vm.Status.ShouldContain("waiting for your answer");
    }

    [Fact]
    public void TheHeaderOffersCancelAndCarryOnDuringAQuietScan()
    {
        var bar = File.ReadAllText(Repo("MainWindow.xaml"));
        bar = bar[bar.IndexOf("x:Name=\"PageTopBar\"", StringComparison.Ordinal)..];
        bar = bar[..bar.IndexOf("</Grid>", StringComparison.Ordinal)];

        bar.ShouldContain("Command=\"{Binding CancelCommand}\"");
        bar.ShouldContain("Command=\"{Binding ContinueOnBatteryCommand}\"");
        bar.ShouldContain("{Binding IsQuietlyPaused");
    }

    [Fact]
    public async Task UnpluggingDuringAQuietFullScanShowsThePauseInTheHeader()
    {
        var power = new Unplugged();
        var scanner = new Wide(_tree);
        var vm = Model(scanner, power: power);
        vm.Scope.PauseOnBattery = true;
        vm.Watch.SaveScheduleRun(vm.Watch.Schedule with { Type = ScanType.Full });

        scanner.Hold = true;
        var scan = vm.CheckScheduleAsync(inFront: false);
        await scanner.Started.Task.WaitAsync(TimeSpan.FromSeconds(30));
        vm.IsQuietlyPaused.ShouldBeFalse();
        power.Unplug();
        for (var i = 0; i < 500 && !vm.IsQuietlyPaused; i++)
        {
            await Task.Delay(10);
        }

        vm.IsQuietlyPaused.ShouldBeTrue("there is no scan view to say so");

        vm.CancelCommand.Execute(null);
        await scan;
        vm.IsQuietlyPaused.ShouldBeFalse();
    }

    // ---- D. Smaller ----------------------------------------------------------------------------------

    [Fact]
    public void LiveWatchOffAndOnAgainTellsAboutASessionStillInBypass()
    {
        var tracker = new LiveModeTracker();
        var bypass = new LiveModeMessage("PreToolUse", "bypassPermissions", new string('A', 16), @"D:\work", "Bash");
        tracker.Observe(bypass, DateTimeOffset.UnixEpoch)!.Alert.ShouldNotBeNull();
        tracker.Observe(bypass, DateTimeOffset.UnixEpoch).ShouldBeNull("one alert per change");

        tracker.Forget();

        tracker.Active(DateTimeOffset.UnixEpoch).ShouldBeEmpty();
        tracker.Observe(bypass, DateTimeOffset.UnixEpoch)!.Alert.ShouldNotBeNull();
    }

    [Fact]
    public async Task TheReportIsLetGoInTheTray()
    {
        _tree.Write(UserSettings, Risky);
        var vm = Model(new Wide(_tree));
        await vm.ScanAsync();
        var report = typeof(MainViewModel).GetField("_report", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        report.GetValue(vm).ShouldNotBeNull();

        vm.ReleaseForTray();

        report.GetValue(vm).ShouldBeNull();
    }

    [Fact]
    public void AWiderSearchKeepsItsFoldersAndGainsNewOnes()
    {
        var full = new ProjectSearchResult([new FoundProject(@"D:\a", ProjectMarkers.None, "1")], [], []);
        var quick = new ProjectSearchResult([new FoundProject(@"d:\A", ProjectMarkers.None, "1"), new FoundProject(@"D:\new", ProjectMarkers.None, "2")], [], []);

        full.With(quick).Projects.Select(p => p.Root).ShouldBe([@"D:\a", @"D:\new"]);
    }

    [Fact]
    public void TwoSessionBubbleKeepsAnsweringForAllAfterALaterQuietAlert()
    {
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System) { On = true };
        var surface = new Surface();
        var tracker = new LiveModeTracker();
        var alerts = new RobotAlerts(watch, surface, () => { }, _ => { }, () => tracker.Active(DateTimeOffset.UnixEpoch.AddMinutes(5)), f => (f, f));
        LiveModeMessage Msg(char session) => new("PreToolUse", "auto", new string(session, 16), @"D:\work", "Bash");

        var first = tracker.Observe(Msg('A'), DateTimeOffset.UnixEpoch)!.Alert!;
        alerts.Notify(first, watch.Add(first, new RelayCommand(() => { }, () => true), null, string.Empty));
        var second = tracker.Observe(Msg('B'), DateTimeOffset.UnixEpoch.AddMinutes(1))!.Alert!;
        alerts.Notify(second, watch.Add(second, new RelayCommand(() => { }, () => true), null, string.Empty));
        var answer = surface.Answer!;

        var rise = new RiskRise("note", "Good to know", "Nothing urgent.", AgentLevel.AsksFirst, null, null);
        var note = WatchAlert.For([rise], watch.Choices, DateTimeOffset.UnixEpoch)!;
        alerts.Notify(note, watch.Add(note, new RelayCommand(() => { }, () => true), null, string.Empty));

        answer(RobotAnswer.GotIt);
        watch.HasSeriousAlert.ShouldBeFalse("the bubble answers for the sessions it named");
    }

    [Fact]
    public void TheTraysScanWaitsForTheRefreshLikeTheRobots()
    {
        var app = File.ReadAllText(Repo("App.xaml.cs"));
        var scan = app[app.IndexOf("scan: () =>", StringComparison.Ordinal)..];
        scan = scan[..scan.IndexOf("pause:", StringComparison.Ordinal)];
        scan.ShouldContain("ShowWindow();", customMessage: "the window comes forward even during a quiet scan, or Cancel can't be reached");
        scan.IndexOf("ShowWindow();", StringComparison.Ordinal).ShouldBeLessThan(scan.IndexOf("model.ScanNowCommand.Execute(null);", StringComparison.Ordinal));
    }

    // ---- Fakes ----------------------------------------------------------------------------------------

    private static string Repo(string file) => Architecture.Repo.At("src", "Ravionix.AIGuard.Desktop", file);

    /// <summary>A Quick scan sees no project folder; a Full one finds them; a re-read reads what its search names.</summary>
    private sealed class Wide(FixtureTree tree, params string[] projects) : IScanService
    {
        private readonly TaskCompletionSource _go = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public List<ScanScope> Scopes { get; } = [];

        public List<ScanScope> Rescans { get; } = [];

        public List<ScanScope> Refreshes { get; } = [];

        public List<ProjectSearchResult> Joined { get; } = [];

        public string[] Roots { get; set; } = projects;

        public bool QuickSeesAll { get; init; }

        public IReadOnlyDictionary<string, string> CopyOf { get; init; } = new Dictionary<string, string>();

        public void Let() => _go.TrySetResult();

        public bool Stop { get; set; }

        public bool Hold { get; set; }

        public TaskCompletionSource Started { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();

        public MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Scopes.Add(scope);
            if (Hold)
            {
                Started.TrySetResult();
                Task.Delay(Timeout.Infinite, cancellationToken).GetAwaiter().GetResult();
            }

            if (Stop)
            {
                throw new InvalidOperationException("fake failure");
            }

            var roots = scope.Type == ScanType.Quick && !QuickSeesAll ? [] : Roots;
            return Read(roots, new ProjectSearchResult([.. roots.Select(r => new FoundProject(r, ProjectMarkers.None, "print"))], [], []) { CopyOf = CopyOf });
        }

        public MachineScanResult RescanWithRecorded(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Refreshes.Add(scope);
            return Read([.. search.Projects.Select(p => p.Root)], search);
        }

        public MachineScanResult ScanJoined(ScanScope scope, ProjectSearchResult join, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Scopes.Add(scope);
            Joined.Add(join);
            var walked = new ProjectSearchResult([.. Roots.Select(r => new FoundProject(r, ProjectMarkers.None, "print"))], [], []);
            var search = walked.With(join);
            return Read([.. search.Projects.Select(p => p.Root)], search);
        }

        private MachineScanResult Read(string[] roots, ProjectSearchResult search) => tree.ScanMachine(roots) with { ProjectSearch = search };

        public MachineScanResult Rescan(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Rescans.Add(scope);
            if (Hold)
            {
                Started.TrySetResult();
                _go.Task.Wait(cancellationToken);
            }

            return tree.ScanMachine([.. search.Projects.Select(p => p.Root)]) with { ProjectSearch = search };
        }
    }

    private sealed class Inline<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }

    private sealed class Unplugged : IPowerSource
    {
        public bool OnBattery { get; private set; }

        public event EventHandler? Changed;

        public void Unplug()
        {
            OnBattery = true;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private enum Step
    {
        Apply,
        Skip,
        Rest,
    }

    private sealed class Confirming : IConfirmService
    {
        public Func<FixPreviewViewModel, Step> Answer { get; set; } = _ => Step.Apply;

        public bool BatchAnswer { get; init; } = true;

        public Action<BatchFixViewModel>? OnBatch { get; init; }

        public Action<FixPreviewViewModel>? OnPreview { get; init; }

        public List<FixPreviewViewModel> Previews { get; } = [];

        public List<BatchFixViewModel> Batches { get; } = [];

        public bool Confirm(string title, string message) => true;

        public bool ConfirmFix(FixPreviewViewModel preview)
        {
            Previews.Add(preview);
            OnPreview?.Invoke(preview);
            switch (Answer(preview))
            {
                case Step.Skip:
                    preview.Skip();
                    return false;
                case Step.Rest when preview.HasRest:
                    preview.ChooseRest();
                    return false;
                default:
                    return true;
            }
        }

        public bool ConfirmBatch(BatchFixViewModel batch)
        {
            Batches.Add(batch);
            OnBatch?.Invoke(batch);
            return BatchAnswer;
        }
    }

    private sealed class Surface : IRobotSurface
    {
        public Action<RobotAnswer>? Answer { get; private set; }

        public void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered) => Answer = answered;

        public void HideNotice()
        {
        }
    }

    private sealed class Check : IUserCheck
    {
        public Task<CheckOutcome>? Waiting { get; set; }

        public Task<CheckOutcome> ConfirmAsync(string reason) => Waiting ?? Task.FromResult(CheckOutcome.Confirmed);

        public Task<string> StatusAsync() => Task.FromResult("test");
    }

    private sealed class NoClipboard : IClipboardService
    {
        public void SetText(string text)
        {
        }
    }

    private sealed class NoSave : ISaveFileService
    {
        public string? AskForHtmlPath(string suggestedFileName) => null;
    }

    private sealed class NoWriter : IReportFileWriter
    {
        public void Write(string path, string text)
        {
        }
    }

    private sealed class NoOpener : IFileLocationOpener
    {
        public (bool Opened, string? Reason) TryOpen(string path) => (false, null);
    }
}
