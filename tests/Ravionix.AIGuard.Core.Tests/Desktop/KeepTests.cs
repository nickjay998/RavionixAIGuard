using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F28 (Advisor, owner): "Keep this, I know the risk". Windows Hello first; the finding stays listed under "Kept on
/// purpose" and no longer counts toward the High count, ACT NOW, the robot's red or the badges. The keep is tied to a
/// print of each place's masked evidence, so a new place or a changed line ends it and a narrower view doesn't. "Stop
/// keeping" needs no Hello. Watch knows nothing of keeps, so a new risk of the same rule elsewhere still alerts.
/// </summary>
public sealed class KeepTests : IDisposable
{
    private const string Bypass = "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}";

    private readonly FixtureTree _tree = new();
    private readonly MemoryWatchSettings _settings = new();
    private readonly Check _check = new();

    public KeepTests() => _tree.InstallProgram(AgentKind.ClaudeCode);

    public void Dispose() => _tree.Dispose();

    private MainViewModel Model() => new(new Scanner(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
        watch: new WatchViewModel(_settings, TimeProvider.System, check: _check));

    private async Task<(MainViewModel Vm, ItemViewModel Item)> ScannedWithBypassAsync()
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), Bypass);
        var vm = Model();
        await vm.ScanAsync();
        return (vm, vm.Items.Single(i => i.RuleId == "CC-MODE-BYPASS"));
    }

    [Fact]
    public async Task KeepingAsksWindowsHelloAndANoChangesNothing()
    {
        var (vm, item) = await ScannedWithBypassAsync();
        var high = vm.HighCount;
        _check.Answer = CheckOutcome.NotConfirmed;
        vm.SelectedItem = item;

        await vm.KeepAsync(item);

        _check.Reasons.ShouldHaveSingleItem().ShouldStartWith("Confirm it's you to keep \"");
        item.IsKept.ShouldBeFalse();
        vm.HighCount.ShouldBe(high);
        vm.Status.ShouldBe("Not confirmed, so it still counts.");
        _settings.Load().Kept.ShouldBeEmpty();
    }

    [Fact]
    public async Task AKeptFindingStaysListedLastButNoLongerCounts()
    {
        var (vm, item) = await ScannedWithBypassAsync();
        var high = vm.HighCount;
        vm.Rating!.Level.ShouldBe(MachineRating.ActNow);
        var fixable = vm.FixableCount;
        vm.SelectedItem = item;
        vm.KeepCommand.CanExecute(null).ShouldBeTrue();

        vm.KeepCommand.Execute(null);
        await Task.Yield();

        item.IsKept.ShouldBeTrue();
        item.KeptText.ShouldStartWith("Kept on purpose on ");
        item.RowLine.ShouldStartWith("Kept on purpose on ");
        vm.HighCount.ShouldBe(high - 1);
        vm.FixableCount.ShouldBe(fixable - (item.HasOneClickFix ? 1 : 0), "Fix N now leaves a kept finding alone");
        vm.Items.ShouldContain(item, "it stays listed");
        vm.VisibleItems[^1].ShouldBe(item, "kept findings sit last");
        vm.KeptCount.ShouldBe(1);
        vm.ShowingText.ShouldEndWith("· 1 kept on purpose");
        vm.FindingsBadgeText.ShouldBe(vm.HighCount == 1 ? "1 serious finding" : $"{vm.HighCount} serious findings");
        vm.TopActions.ShouldNotContain(a => a.Text == item.Title);
        if (vm.HighCount == 0)
        {
            vm.Rating!.Level.ShouldNotBe(MachineRating.ActNow, "the rating is over what still counts");
            vm.RobotMood.ShouldNotBe(Ravionix.AIGuard.Desktop.Robot.RobotMood.Alert);
        }

        vm.FilterToCheck = true;
        vm.VisibleItems.ShouldNotContain(item);
        vm.FilterKept = true;
        vm.VisibleItems.ShouldBe([item]);
        vm.Watch.KeptLines.ShouldHaveSingleItem().Text.ShouldStartWith("Kept on purpose on ");
    }

    [Fact]
    public async Task TheKeepLastsAcrossScansUntilWhatWasFoundChanges()
    {
        var (vm, item) = await ScannedWithBypassAsync();
        await vm.KeepAsync(item);

        await vm.ScanAsync();
        vm.Items.Single(i => i.RuleId == "CC-MODE-BYPASS").IsKept.ShouldBeTrue("same evidence, still kept");

        // Another print stands for changed evidence: the keep ends and it counts again.
        var kept = _settings.Load().Kept.Single();
        _settings.Save(_settings.Load() with { Kept = [kept with { Places = [new string('0', 16)] }] });
        var again = Model();
        await again.ScanAsync();
        var fresh = again.Items.Single(i => i.RuleId == "CC-MODE-BYPASS");
        fresh.IsKept.ShouldBeFalse();
        again.HighCount.ShouldBeGreaterThan(0);
    }

    [Fact]
    public void AKeepEndsOnANewPlaceAChangedLineOrAHigherLevelButNotOnAView()
    {
        var a = new RiskSource(new FindingLocation(@"C:\p\.claude\settings.json", "permissions.allow[0]"), AgentKind.ClaudeCode, "R", "Bash(*)");
        var b = a with { Location = new FindingLocation(@"D:\q\.claude\settings.json", "permissions.allow[0]") };
        var both = new RiskItem("R", Severity.Medium, Confidence.Certain, "2 projects", "2 projects (in 2 folders).", "why", "fix", [a, b], [], a.Location.Path);
        var keep = new KeptItem("R", a.Location.Path, both.Title, DateTimeOffset.UnixEpoch, both.Severity, RiskEngine.KeepPlaces(both));
        bool Holds(RiskItem item) => keep.Holds(item.RuleId, item.Severity, RiskEngine.KeepPlaces(item));

        keep.Places.Count.ShouldBe(2);
        Holds(both).ShouldBeTrue();
        Holds(both with { Sources = [b], Title = "q", WhatWeFound = "q: Bash(*)", CopyPath = b.Location.Path }).ShouldBeTrue("a Quick scan sees fewer places: nothing changed");
        Holds(both with { Severity = Severity.Info }).ShouldBeTrue("a lower level is not news");

        Holds(both with { Severity = Severity.High }).ShouldBeFalse("a higher level");
        Holds(both with { Sources = [a, b, a with { Location = new FindingLocation(@"E:\r\.mcp.json", "x") }] }).ShouldBeFalse("a new place");
        Holds(both with { Sources = [a with { Evidence = "Bash(curl *)" }, b] }).ShouldBeFalse("a changed line");
        keep.Holds("OTHER", Severity.Medium, keep.Places).ShouldBeFalse();
    }

    [Fact]
    public void APlaceIsTheSamePlaceWhateverItsPathsCasing()
    {
        var lower = new RiskSource(new FindingLocation(@"c:\users\me\p\.claude\settings.json", "permissions.allow[0]"), AgentKind.ClaudeCode, "R", "Bash(*)");
        var upper = lower with { Location = new FindingLocation(@"C:\Users\Me\P\.claude\settings.json", "permissions.allow[0]") };
        RiskItem Item(RiskSource place) => new("R", Severity.High, Confidence.Certain, "T", "T", "why", "fix", [place], [], place.Location.Path);

        RiskEngine.KeepPlaces(Item(lower)).ShouldBe(RiskEngine.KeepPlaces(Item(upper)));
    }

    [Fact]
    public async Task AQuickScanSeeingOneOfTwoPlacesLeavesTheKeepAndTheRatingAlone()
    {
        var a = _tree.Project("alpha");
        var b = _tree.Project("beta");
        _tree.Write(Path.Combine(a, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        _tree.Write(Path.Combine(b, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var both = new Scanner(_tree, a, b);
        var scanner = new Switching { Now = both };
        var vm = new MainViewModel(scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
            watch: new WatchViewModel(_settings, TimeProvider.System, check: _check));
        await vm.ScanAsync();
        foreach (var item in vm.Items.Where(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").ToList())
        {
            await vm.KeepAsync(item);
        }

        var high = vm.HighCount;

        scanner.Now = new Scanner(_tree, a);
        await vm.ScanAsync();

        vm.Items.Where(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").ShouldAllBe(i => i.IsKept);
        vm.HighCount.ShouldBe(high);
        _settings.Load().Kept.ShouldNotBeEmpty("a narrower view is not an ended keep");
    }

    [Fact]
    public async Task TwoFindingsOfOneRuleInOneFileCanBothBeKept()
    {
        var watch = new WatchViewModel(_settings, TimeProvider.System, check: _check);
        KeptItem Keep(string title, string print) => new("MCP-X", @"C:\u\.claude\settings.json", title, DateTimeOffset.UnixEpoch, Severity.High, [print]);

        await watch.KeepAsync(Keep("github server", "aaaa"));
        await watch.KeepAsync(Keep("slack server", "bbbb"));

        watch.Kept.Count.ShouldBe(2);
        watch.KeptFor("MCP-X", Severity.High, ["aaaa"]).ShouldNotBeNull().Title.ShouldBe("github server");
        watch.KeptFor("MCP-X", Severity.High, ["bbbb"]).ShouldNotBeNull().Title.ShouldBe("slack server");

        watch.StopKeeping("MCP-X", Severity.High, ["aaaa"]);
        watch.Kept.ShouldHaveSingleItem().Title.ShouldBe("slack server", "stopping one leaves the other");
    }

    [Fact]
    public async Task AnEndedKeepLeavesHistoryAndTheKeptFilterLetsGo()
    {
        var (vm, item) = await ScannedWithBypassAsync();
        await vm.KeepAsync(item);
        vm.FilterKept = true;

        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"default\"}}");
        await vm.ScanAsync();

        _settings.Load().Kept.ShouldBeEmpty("its file was read and the finding is gone");
        vm.Watch.KeptLines.ShouldBeEmpty();
        vm.FilterKept.ShouldBeFalse("no chip, so no empty list behind it");
        vm.FilterAll.ShouldBeTrue();
    }

    [Fact]
    public async Task ANewFindingOfTheSameRuleElsewhereIsNeverKeptBeforeOrAfterARestart()
    {
        var a = _tree.Project("alpha");
        var b = _tree.Project("beta");
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var reader = new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default);
        var store = new WatchSettingsStore(path, reader);
        _tree.Write(Path.Combine(a, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var scanner = new Switching { Now = new Scanner(_tree, a) };
        MainViewModel Window() => new(scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
            watch: new WatchViewModel(store, TimeProvider.System, check: _check));
        var vm = Window();
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT"));

        _tree.Write(Path.Combine(b, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var onlyB = new Scanner(_tree, b);
        scanner.Now = onlyB;
        await vm.ScanAsync();
        vm.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").IsKept.ShouldBeFalse();

        var restarted = Window();
        await restarted.ScanAsync();
        restarted.Items.Single(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").IsKept.ShouldBeFalse("the same after a restart");
        restarted.HighCount.ShouldBeGreaterThan(0);
    }

    [Fact]
    public void AKeepThatDoesntFitIsRefusedAndExistingKeepsAreLeftAlone()
    {
        var watch = new WatchViewModel(_settings, TimeProvider.System, check: _check);
        KeptItem Keep(string title, int places) => new("R", "p", title, DateTimeOffset.UnixEpoch, Severity.High, [.. Enumerable.Range(0, places).Select(n => $"{title}{n}")]);

        watch.WhyNotKeep(Keep("huge", WatchSettingsStore.MaxKeptPlaces + 1)).ShouldNotBeNull().ShouldContain("Fix it instead");
        watch.WhyNotKeep(Keep("fits", WatchSettingsStore.MaxKeptPlaces)).ShouldBeNull();

        var full = Enumerable.Range(0, 40).Select(i => Keep($"k{i}", 500)).ToList();
        _settings.Save(WatchSettings.Default with { Kept = full });
        var loaded = new WatchViewModel(_settings, TimeProvider.System, check: _check);
        loaded.WhyNotKeep(Keep("one more", 1)).ShouldNotBeNull().ShouldContain("Stop keeping some");
        loaded.Kept.Count.ShouldBe(40);

        var many = Enumerable.Range(0, WatchSettingsStore.MaxKept).Select(i => Keep($"m{i}", 1)).ToList();
        _settings.Save(WatchSettings.Default with { Kept = many });
        new WatchViewModel(_settings, TimeProvider.System, check: _check).WhyNotKeep(Keep("one more", 1)).ShouldNotBeNull();
    }

    [Fact]
    public async Task ARefusedKeepSaysSoBeforeWindowsHelloAsks()
    {
        var (_, item) = await ScannedWithBypassAsync();
        _settings.Save(_settings.Load() with { Kept = [.. Enumerable.Range(0, WatchSettingsStore.MaxKept).Select(i => new KeptItem("R", "p", $"m{i}", DateTimeOffset.UnixEpoch, Severity.High, [$"{i}"]))] });
        var full = Model();
        await full.ScanAsync();
        _check.Reasons.Clear();

        await full.KeepAsync(full.Items.Single(i => i.RuleId == item.RuleId));

        _check.Reasons.ShouldBeEmpty();
        full.Status.ShouldContain("Stop keeping some");
    }

    [Fact]
    public async Task AnyKeepCanBeStoppedFromHistoryWithNoFindingListed()
    {
        var (vm, item) = await ScannedWithBypassAsync();
        await vm.KeepAsync(item);
        var high = vm.HighCount;
        var orphan = new KeptItem("OLD", @"C:\old\.env", "An old key", DateTimeOffset.UnixEpoch, Severity.High, ["aaaa"]);
        await vm.Watch.KeepAsync(orphan);
        vm.Watch.KeptLines.Count.ShouldBe(2);

        vm.Watch.KeptLines.Single(l => l.What == orphan.Title).StopCommand.Execute(null);
        _settings.Load().Kept.ShouldHaveSingleItem().RuleId.ShouldBe(item.RuleId);

        vm.Watch.KeptLines.Single().StopCommand.Execute(null);
        vm.Items.Single(i => i.RuleId == item.RuleId).IsKept.ShouldBeFalse("it counts again straight away");
        vm.HighCount.ShouldBe(high + 1);
    }

    [Fact]
    public void AFileThatWouldNotLoadIsNeverWrittenAndTheUserIsTold()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var store = new WatchSettingsStore(path, new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default));
        store.Save(WatchSettings.Default with { On = true }).ShouldBeTrue();
        var good = File.ReadAllBytes(path);

        // Real rule ids and a non-ASCII path, which is written out as escapes: well past what the plain text suggests.
        var folder = @"C:\Users\Ñandú\Документы\проекты\" + new string('ё', 120);
        var keeps = Enumerable.Range(0, WatchSettingsStore.MaxKept).Select(i => new KeptItem(
            "CC-HOOK-SESSIONSTART-PROJECT",
            $@"{folder}\{i}\.claude\settings.local.json",
            $"{folder} lets Claude run any command without asking",
            DateTimeOffset.UnixEpoch,
            Severity.High,
            [.. Enumerable.Range(0, 40).Select(n => $"{i:D8}{n:D8}")])).ToList();

        store.Save(WatchSettings.Default with { On = true, Kept = keeps }).ShouldBeFalse();

        File.ReadAllBytes(path).ShouldBe(good, "the good file is left as it was");
        store.Load().On.ShouldBeTrue();
    }

    [Fact]
    public async Task ARefusedSaveChangesNothingAndTheWindowSaysSo()
    {
        var (_, item) = await ScannedWithBypassAsync();
        var full = new FullStore();
        var vm = new MainViewModel(new Scanner(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
            watch: new WatchViewModel(full, TimeProvider.System, check: _check));
        await vm.ScanAsync();

        await vm.KeepAsync(vm.Items.Single(i => i.RuleId == item.RuleId));

        vm.Watch.Kept.ShouldBeEmpty();
        vm.Status.ShouldContain("settings file is full");
    }

    [Fact]
    public async Task ALineThatOnlyMovedKeepsItsKeep()
    {
        var project = _tree.Project("alpha");
        var file = Path.Combine(project, ".claude", "settings.local.json");
        _tree.Write(file, "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        var vm = new MainViewModel(new Scanner(_tree, project), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
            watch: new WatchViewModel(_settings, TimeProvider.System, check: _check));
        await vm.ScanAsync();
        await vm.KeepAsync(vm.Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT" && i.Severity == Severity.High));

        _tree.Write(file, "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        await vm.ScanAsync();

        vm.Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").IsKept.ShouldBeTrue("removing another entry changes nothing about this one");
        _settings.Load().Kept.ShouldNotBeEmpty();
    }

    [Fact]
    public void ANewKeepIsRefusedPastTheHeadroomSoKeepsCantFillTheFile()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var store = new WatchSettingsStore(path, new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default));
        var folder = new string('ё', 60);
        var keeps = Enumerable.Range(0, 300).Select(i => new KeptItem(
            "CC-HOOK-SESSIONSTART-PROJECT", $@"C:\{folder}\{i}\settings.json", $"{folder} {i}", DateTimeOffset.UnixEpoch, Severity.High, [.. Enumerable.Range(0, 60).Select(n => $"{i:D8}{n:D8}")])).ToList();
        store.Save(WatchSettings.Default with { Kept = keeps }).ShouldBeTrue();
        new FileInfo(path).Length.ShouldBeGreaterThan(768 * 1024);

        var watch = new WatchViewModel(store, TimeProvider.System, check: _check);
        watch.WhyNotKeep(new KeptItem("R", "p", "one more", DateTimeOffset.UnixEpoch, Severity.High, ["a"])).ShouldNotBeNull();
        watch.Kept.Count.ShouldBe(300, "existing keeps are left alone");
    }

    [Fact]
    public async Task ARefusedMuteScheduleOrPauseChangesNothingAndSaysSoEveryTime()
    {
        var store = new FullStore();
        var watch = new WatchViewModel(store, TimeProvider.System, check: _check) { };
        var told = 0;
        watch.PropertyChanged += (_, e) => told += e.PropertyName == nameof(WatchViewModel.SaveRefused) ? 1 : 0;
        var rise = new RiskRise("risk|x", "Something", "why", Ravionix.AIGuard.Core.Views.AgentLevel.FullControl, null, "R");

        (await watch.MuteAsync(rise)).ShouldBeFalse();
        watch.Muted.ShouldBeEmpty();
        told.ShouldBe(1);

        (await watch.SetScheduleAsync(watch.Schedule with { Time = new TimeOnly(9, 0) })).ShouldBeFalse();
        watch.Schedule.Time.ShouldBe(new TimeOnly(12, 0));
        told.ShouldBe(2, "the same words, said again");
    }

    [Fact]
    public async Task ARefusedPauseDoesNotPause()
    {
        var store = new FullStore { Start = WatchSettings.Default with { On = true } };
        var watch = new WatchViewModel(store, TimeProvider.System, check: _check);

        (await watch.PauseAsync(TimeSpan.FromHours(1))).ShouldBeFalse();

        watch.IsPaused.ShouldBeFalse();
    }

    [Fact]
    public void ARefusedLiveModeSaveSaysSo()
    {
        var watch = new WatchViewModel(new FullStore(), TimeProvider.System, check: _check);

        watch.SaveLiveMode(LiveModeWatch.TellMe);

        watch.LiveMode.ShouldBe(LiveModeWatch.Off);
        watch.SaveRefused.ShouldNotBeEmpty();
    }

    [Fact]
    public void AKeepCutShortInTheFileIsNotAKeep()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var store = new WatchSettingsStore(path, new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default));
        _tree.Write(path, "{\"kept\": [{\"rule\": \"R\", \"path\": \"p\", \"title\": \"t\", \"at\": \"2026-10-30T00:00:00Z\", \"level\": \"High\", \"places\": [\"a\", 7]}]}");

        store.Load().Kept.ShouldBeEmpty("a keep is whole or it isn't one");
    }

    [Fact]
    public async Task StopKeepingNeedsNoCheckAndItCountsAgain()
    {
        var (vm, item) = await ScannedWithBypassAsync();
        var high = vm.HighCount;
        await vm.KeepAsync(item);
        _check.Reasons.Clear();
        vm.SelectedItem = item;

        vm.StopKeepingCommand.Execute(null);

        _check.Reasons.ShouldBeEmpty("counting again is more watchful");
        item.IsKept.ShouldBeFalse();
        vm.HighCount.ShouldBe(high);
        _settings.Load().Kept.ShouldBeEmpty();
        vm.Watch.KeptLines.ShouldBeEmpty();
    }

    [Fact]
    public async Task NotesCanNotBeKept()
    {
        var (vm, _) = await ScannedWithBypassAsync();
        var note = vm.Items.FirstOrDefault(i => i.Severity == Severity.Info);
        if (note is not null)
        {
            note.CanKeep.ShouldBeFalse();
            vm.SelectedItem = note;
            vm.KeepCommand.CanExecute(null).ShouldBeFalse();
        }
    }

    [Fact]
    public void KeepsAreSavedMaskedAndDroppedWhenTheFileIsChangedOutsideTheApp()
    {
        var path = Path.Combine(_tree.Home, "watch-settings.json");
        var reader = new SafeFileReader(new NeverReadPolicy(_tree.Environment), ReadLimits.Default);
        var store = new WatchSettingsStore(path, reader, new Signer(new FixedKey(), reader));
        var token = new FakeSecrets(seed: 4).GitHub();
        var keep = new KeptItem("CC-MODE-BYPASS", @"C:\Users\me\.claude\settings.json", $"Token {token}", DateTimeOffset.UnixEpoch, Severity.High, [new string('a', 16)]);
        store.Save(WatchSettings.Default with { Kept = [keep] });

        File.ReadAllText(path).ShouldNotContain(token);
        var read = store.Load().Kept.ShouldHaveSingleItem();
        read.RuleId.ShouldBe(keep.RuleId);
        read.Places.ShouldBe(keep.Places);
        read.Level.ShouldBe(Severity.High);

        File.WriteAllText(path, File.ReadAllText(path).Replace("\"on\": false", "\"on\": true", StringComparison.Ordinal));
        store.Load().Kept.ShouldBeEmpty("a keep quiets AI Guard, so a changed file loses them");
    }

    [Fact]
    public async Task WatchStillAlertsOnANewRiskOfTheSameRuleElsewhere()
    {
        var a = _tree.Project("alpha");
        var b = _tree.Project("beta");
        _tree.Write(Path.Combine(a, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var vm = new MainViewModel(new Scanner(_tree, a, b), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
            watch: new WatchViewModel(_settings, TimeProvider.System, check: _check));
        await vm.ScanAsync();
        var item = vm.Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT");
        await vm.KeepAsync(item);
        var before = RiskSnapshot.From(vm.LastResult!);

        _tree.Write(Path.Combine(b, ".claude", "settings.local.json"), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        await vm.ScanAsync();
        var rises = before.RisesTo(RiskSnapshot.From(vm.LastResult!));

        rises.ShouldContain(r => r.RuleId == "CC-RULE-ALLOW-PROJECT" && r.File != null && r.File.StartsWith(b, StringComparison.OrdinalIgnoreCase));
        vm.Items.Where(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").ShouldContain(i => !i.IsKept, "the new place counts in the window too");
    }

    private sealed class FullStore : IWatchSettings
    {
        public WatchSettings Start { get; init; } = WatchSettings.Default;

        public WatchSettings Load() => Start;

        public bool Save(WatchSettings settings) => false;
    }

    private sealed class Switching : IScanService
    {
        public required Scanner Now { get; set; }

        public ScanEnvironment Environment => Now.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => Now.Scan(cancellationToken);
    }

    private sealed class Scanner(FixtureTree tree, params string[] projects) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine(projects);
    }

    private sealed class Check : IUserCheck
    {
        public CheckOutcome Answer { get; set; } = CheckOutcome.Confirmed;

        public List<string> Reasons { get; } = [];

        public Task<CheckOutcome> ConfirmAsync(string reason)
        {
            Reasons.Add(reason);
            return Task.FromResult(Answer);
        }

        public Task<string> StatusAsync() => Task.FromResult("test");
    }

    private sealed class FixedKey : IIntegrityKey
    {
        private readonly byte[] _key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

        public byte[] Key() => _key;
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
