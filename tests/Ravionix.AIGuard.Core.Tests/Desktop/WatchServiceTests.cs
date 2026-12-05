using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Tests.Architecture;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Ravionix.AIGuard.Native;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F10 Watch mode in the app, driven by hand: the clock, the folder watches, the process list and the launch reads
/// are fakes, so a test says exactly when a change happens and when the timer ticks.
/// </summary>
public sealed class WatchServiceTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();
    private readonly Clock _clock = new(T0);
    private readonly Folders _folders = new();
    private readonly Processes _processes = new();
    private readonly Launches _launches = new();
    private readonly List<WatchAlert> _alerts = [];
    private readonly List<WatchController> _controllers = [];
    private WatchChoices _choices = new(true, null, new HashSet<string>(StringComparer.Ordinal));

    public WatchServiceTests() => _tree.InstallProgram(AgentKind.ClaudeCode);

    public void Dispose()
    {
        _controllers.ForEach(c => c.Dispose());
        _tree.Dispose();
    }

    private static string Local(string project) => Path.Combine(project, ".claude", "settings.local.json");

    private WatchService Service(params string[] projects)
    {
        var service = new WatchService(new TreeScan(_tree, projects), _folders, _processes, _launches, _clock, () => _choices);
        service.Alerted += (_, alert) => _alerts.Add(alert);
        return service;
    }

    private MachineScanResult Full(params string[] projects) => _tree.ScanMachine(projects);

    [Fact]
    public void ASettingsSaveBecomesOneAlertAfterTwoQuietSecondsAndAFallIsQuiet()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        using var service = Service(project);
        service.Start(Full(project));

        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        _folders.Fire(Path.Combine(project, ".claude"), "settings.local.json");
        _clock.Advance(TimeSpan.FromSeconds(1));
        service.Tick();
        _alerts.ShouldBeEmpty("not yet two quiet seconds");

        _clock.Advance(TimeSpan.FromSeconds(1.5));
        service.Tick();
        var alert = _alerts.ShouldHaveSingleItem();
        alert.Rises.ShouldContain(r => r.RuleId == "CC-RULE-ALLOW-PROJECT");
        service.LastCheck.ShouldBe(_clock.GetUtcNow());

        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        _folders.Fire(Path.Combine(project, ".claude"), "settings.local.json");
        _clock.Advance(TimeSpan.FromSeconds(3));
        service.Tick();
        _alerts.Count.ShouldBe(1, "risk going down is quiet");
    }

    [Fact]
    public void AFileThatIsNotASettingsFileChangesNothing()
    {
        var project = _tree.Project();
        _tree.Write(Local(project), "{}");
        using var service = Service(project);
        service.Start(Full(project));

        _folders.Matters(project, "index.ts").ShouldBeFalse("an agent edits code all day; only settings files matter");
        _folders.Matters(project, ".mcp.json").ShouldBeTrue();
        _folders.Matters(Path.Combine(project, ".claude"), "settings.json").ShouldBeTrue("a settings file can appear");
    }

    [Fact]
    public void WhilePausedNothingIsSaidButWhatIsComparedKeepsUp()
    {
        var project = _tree.Project();
        _tree.Write(Local(project), "{}");
        using var service = Service(project);
        service.Start(Full(project));
        _choices = _choices with { PausedUntil = T0.AddHours(1) };

        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        _folders.Fire(Path.Combine(project, ".claude"), "settings.local.json");
        _clock.Advance(TimeSpan.FromSeconds(3));
        service.Tick();
        _alerts.ShouldBeEmpty();

        _choices = _choices with { PausedUntil = null };
        _folders.Fire(Path.Combine(project, ".claude"), "settings.local.json");
        _clock.Advance(TimeSpan.FromSeconds(3));
        service.Tick();
        _alerts.ShouldBeEmpty("the change was seen while paused; it is not news later");
    }

    [Fact]
    public void AnAgentStartedInFullControlIsOneAlertAndAnUnreadableOneIsListed()
    {
        using var service = Service();
        _processes.Now = [new RunningProcess(10, 1, "explorer.exe", null)];
        service.Start(Full());

        _processes.Now = [new RunningProcess(10, 1, "explorer.exe", null), new RunningProcess(20, 10, "claude.exe", null), new RunningProcess(30, 10, "codex.exe", null)];
        _launches.Reads[20] = new LaunchRead(LaunchStatus.Read, new LaunchMode(AgentKind.ClaudeCode, AgentLevel.FullControl, ["--dangerously-skip-permissions"]));
        _launches.Reads[30] = LaunchRead.NotChecked;
        _clock.Advance(WatchService.LaunchEvery);
        service.Tick();

        var alert = _alerts.ShouldHaveSingleItem();
        alert.Title.ShouldBe("Claude Code was started in Full control");
        alert.Why.ShouldBe("It was started with --dangerously-skip-permissions, so it can act without asking you.");
        service.Unreadable.ShouldBe(["codex.exe"]);

        _clock.Advance(WatchService.LaunchEvery);
        service.Tick();
        _alerts.Count.ShouldBe(1, "a process is new once");
    }

    [Fact]
    public void TheWatchListIsRefreshedAfterEachScan()
    {
        var a = _tree.Project("a");
        _tree.Write(Local(a), "{}");
        using var service = Service(a);
        service.Start(Full(a));
        _folders.Watched.ShouldContain(a);

        var b = _tree.Project("b");
        _tree.Write(Local(b), "{}");
        service.Start(Full(a, b));
        _folders.Watched.ShouldContain(b);
        _folders.Disposed.ShouldBeGreaterThan(0, "the old watches are closed first");

        service.Stop();
        service.Running.ShouldBeFalse();
    }

    [Fact]
    public void TheControllerShowsAnAlertWithTheUsualButtonsAndKeepRemovesIt()
    {
        var notifier = new Notifier();
        var model = new MainViewModel(new TreeScan(_tree, []), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock);
        using var controller = new WatchController(model, Service(), notifier, action => action(), _clock);
        var rise = new RiskRise("risk|CC-RULE-ALLOW-PROJECT|X", "ShopFront lets Claude run any command without asking", "Any Bash command runs without asking.", AgentLevel.FullControl, null, "CC-RULE-ALLOW-PROJECT");

        controller.Present(WatchAlert.For([rise], _choices, T0)!);

        notifier.Shown.ShouldHaveSingleItem().Buttons.Select(b => b.Label).ShouldBe(["Remove", "Keep"]);
        var shown = model.Watch.Alerts.ShouldHaveSingleItem();
        shown.FixLabel.ShouldBe("Remove");
        notifier.Click(new AlertActivation("keep", rise.Key));
        model.Watch.Alerts.ShouldBeEmpty();
    }

    /// <summary>
    /// F21c (owner: "one is enough"): with the desktop robot on screen, an alert comes from the robot and not as a
    /// Windows notification; with the robot hidden or turned off, it is a Windows notification as before.
    /// </summary>
    [Theory]
    [InlineData(true, false, false, true)]
    [InlineData(false, false, false, false)]
    [InlineData(true, true, false, false)]
    [InlineData(true, false, true, false)]
    public void AnAlertComesFromTheRobotOrAsANotificationNeverBoth(bool robotOn, bool hidden, bool watchOffForRobot, bool fromRobot)
    {
        var notifier = new Notifier();
        var model = new MainViewModel(new TreeScan(_tree, []), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock);
        model.Watch.On = true;
        model.Watch.RobotOnDesktop = robotOn;
        if (hidden)
        {
            model.Watch.HideRobot(TimeSpan.FromHours(1));
        }

        var robot = new RobotProbe(watchOffForRobot ? () => false : () => model.Watch.RobotShowing);
        using var controller = new WatchController(model, Service(), notifier, action => action(), _clock, robot);
        var rise = new RiskRise("agent|ClaudeCode", "Claude Code changed its permissions", "It can now run any command without asking you.", AgentLevel.FullControl, null, null);

        controller.Present(WatchAlert.For([rise], _choices, T0)!);

        robot.Told.ShouldBe(fromRobot ? 1 : 0);
        notifier.Shown.Count.ShouldBe(fromRobot ? 0 : 1);
        model.Watch.Alerts.ShouldHaveSingleItem("either way, it is in the Watch panel");
    }

    private sealed class RobotProbe(Func<bool> showing) : Ravionix.AIGuard.Desktop.Robot.IRobotAlerts
    {
        public int Told { get; private set; }

        public bool Showing => showing();

        public void Notify(WatchAlert alert, WatchAlertViewModel shown) => Told++;
    }

    [Fact]
    public async Task TheWatchChoicesAreKeptAndAMutedThingIsNotMentionedAgain()
    {
        var store = WatchSettingsStore.ForUser(_tree.Environment, _tree.Reader());
        var watch = new WatchViewModel(store, _clock) { On = true };
        var rise = new RiskRise("agent|ClaudeCode", "Claude Code is now in Full control", "Bypass mode never asks.", AgentLevel.FullControl, null, null);
        (await watch.MuteAsync(rise)).ShouldBeTrue();
        (await watch.PauseAsync(TimeSpan.FromHours(1))).ShouldBeTrue();

        var again = new WatchViewModel(WatchSettingsStore.ForUser(_tree.Environment, _tree.Reader()), _clock);
        again.On.ShouldBeTrue();
        again.IsPaused.ShouldBeTrue();
        again.Muted.ShouldHaveSingleItem().Title.ShouldBe("Claude Code is now in Full control");
        WatchAlert.For([rise], again.Choices with { PausedUntil = null }, T0).ShouldBeNull();

        again.Muted.Single().TellAgainCommand.Execute(null);
        WatchAlert.For([rise], again.Choices with { PausedUntil = null }, T0).ShouldNotBeNull();
    }

    [Fact]
    public void ADamagedChoicesFileReadsAsWatchOff()
    {
        var store = WatchSettingsStore.ForUser(_tree.Environment, _tree.Reader());
        _tree.Write(store.Path, "{\"on\": tru");

        store.Load().ShouldBe(WatchSettings.Default);
    }

    /// <summary>The real reader on this test's own process: it reads, finds no agent, and keeps nothing.</summary>
    [Fact]
    public void TheCommandLineReaderKeepsNothingOfANonAgentProcess()
    {
        var reader = new CommandLineLaunchReader();

        var asNode = reader.ReadAny(Environment.ProcessId, "node.exe");
        asNode.Status.ShouldBeOneOf(LaunchStatus.NotAgent, LaunchStatus.NotChecked);
        asNode.Mode.ShouldBeNull();
        (ReferenceEquals(asNode, LaunchRead.NotAgent) || ReferenceEquals(asNode, LaunchRead.NotChecked))
            .ShouldBeTrue("the shared, empty results: nothing of the command line is in them");

        var asClaude = reader.ReadAny(Environment.ProcessId, "claude.exe");
        if (asClaude.Status == LaunchStatus.Read)
        {
            asClaude.Mode!.Flags.ShouldBeEmpty("the test runner's command line has no agent flags");
            asClaude.Mode.Level.ShouldBe(AgentLevel.AsksFirst);
        }

        reader.Read(Environment.ProcessId, "testhost.exe", "dotnet.exe").ShouldBeSameAs(LaunchRead.Skipped, "not an agent's program: not read at all");
    }

    /// <summary>
    /// F10.1: in the notification area the window lets its scan go and Watch keeps going on its own snapshot; opening
    /// the window reads the settings again with the last folder search, without walking the drives.
    /// </summary>
    [Fact]
    public async Task InTheTrayTheScanIsLetGoAndWatchKeepsGoingAndOpeningReadsItAgain()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        var scan = new TreeScan(_tree, [project]);
        var model = new MainViewModel(scan, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock);
        var service = new WatchService(scan, _folders, _processes, _launches, _clock, () => _choices);
        service.Alerted += (_, alert) => _alerts.Add(alert);
        using var controller = new WatchController(model, service, new Notifier(), action => action(), _clock);
        await model.ScanAsync();
        model.HasResult.ShouldBeTrue();
        model.Watch.On = true;
        service.Running.ShouldBeTrue("started from the window's scan, with no second scan");

        model.ReleaseForTray();
        controller.WindowHidden(true);
        model.IsReleased.ShouldBeTrue();
        model.Items.ShouldBeEmpty();
        model.AgentCards.ShouldBeEmpty();
        model.AddOns.ShouldBeEmpty();
        service.LaunchInterval.ShouldBe(WatchService.LaunchEveryHidden);

        // Watch still sees a change while the window has nothing.
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        _folders.Fire(Path.Combine(project, ".claude"), "settings.local.json");
        _clock.Advance(TimeSpan.FromSeconds(3));
        service.Tick();
        _alerts.ShouldHaveSingleItem();

        // Watch off and on again resumes on what it watched, with no scan result needed.
        model.Watch.On = false;
        service.Running.ShouldBeFalse();
        model.Watch.On = true;
        service.Running.ShouldBeTrue();

        controller.WindowHidden(false);
        await model.RestoreFromTrayAsync();
        model.IsReleased.ShouldBeFalse();
        model.Items.ShouldContain(i => i.Title == "ShopFront lets Claude run any command without asking");
        scan.Rescans.ShouldBe(1, "the last folder search was used again");
        service.LaunchInterval.ShouldBe(WatchService.LaunchEvery);
    }

    /// <summary>
    /// F28 review: a scheduled scan with the window in the notification area compares with Watch's baseline before it
    /// moves, so a new High finding is an alert, once, and the results being let go afterwards loses nothing.
    /// </summary>
    [Fact]
    public async Task ANewHighOnAScheduledTrayScanRaisesOneAlert()
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = T0.AddDays(-2) } });
        var scan = new TreeScan(_tree, []);
        var model = new MainViewModel(scan, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock, watch: new WatchViewModel(settings, _clock));
        var service = new WatchService(scan, _folders, _processes, _launches, _clock, () => _choices);
        var notifier = new Notifier();
        using var controller = new WatchController(model, service, notifier, action => action(), _clock);
        await model.ScanAsync();
        model.Watch.On = true;
        service.Running.ShouldBeTrue();
        notifier.Shown.ShouldBeEmpty();

        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);
        model.ReleaseForTray();

        notifier.Shown.ShouldHaveSingleItem().Alert.Main.Title.ShouldContain("Full control");

        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);
        notifier.Shown.Count.ShouldBe(1, "it is in the baseline now");
    }

    private async Task<(MainViewModel Model, Notifier Notifier)> WatchedWindowAsync(params string[] projects)
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = T0.AddDays(-2) } });
        var scan = new TreeScan(_tree, projects);
        var model = new MainViewModel(scan, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock, watch: new WatchViewModel(settings, _clock));
        var service = new WatchService(scan, _folders, _processes, _launches, _clock, () => _choices);
        var notifier = new Notifier();
        _controllers.Add(new WatchController(model, service, notifier, action => action(), _clock));
        await model.ScanAsync();
        model.Watch.On = true;
        return (model, notifier);
    }

    /// <summary>F28 review, round 2: any new High on a scan nobody is looking at alerts, whatever its rule.</summary>
    [Fact]
    public async Task ANewHighInAnAddOnOnAScheduledTrayScanRaisesAnAlert()
    {
        var (model, notifier) = await WatchedWindowAsync();

        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "wallet", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);
        model.ReleaseForTray();

        notifier.Shown.ShouldHaveSingleItem().Alert.Rises.ShouldContain(r => r.RuleId != null && r.RuleId.StartsWith("ADD-", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ANewHighFakeAppOnAScheduledTrayScanRaisesAnAlert()
    {
        var (model, notifier) = await WatchedWindowAsync();

        _tree.Registry.SetString(Ravionix.AIGuard.Core.Policy.PolicyHive.CurrentUser, Ravionix.AIGuard.Core.FakeApps.FakeAppScanner.UninstallKey + @"\ClaudeHelper", "DisplayName", "CIaude Desktop");
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);
        model.ReleaseForTray();

        notifier.Shown.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task ANewHighLeakedKeyOnAScheduledTrayScanRaisesAnAlert()
    {
        var project = _tree.Project("ShopFront");
        var (model, notifier) = await WatchedWindowAsync(project);

        _tree.Write(Path.Combine(project, ".env"), $"ANTHROPIC_API_KEY={new FakeSecrets(seed: 41).Anthropic()}\n");
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);
        model.ReleaseForTray();

        notifier.Shown.ShouldHaveSingleItem().Alert.Rises.ShouldContain(r => r.RuleId != null && r.RuleId.StartsWith("SEC-", StringComparison.Ordinal));
    }

    [Fact]
    public void ANewMediumDoesNotInterruptAndAKeptHighDoesNotAlert()
    {
        using var service = Service();
        service.Start(Full());

        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "tools", "SKILL.md"), "---\nname: tools\ndescription: tools\n---\ncurl -LsSf https://astral.sh/uv/install.sh | sh\n");
        service.Compare(Full());
        _alerts.ShouldBeEmpty("a new Medium waits for the user");

        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "wallet", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        service.Compare(Full(), _ => true);
        _alerts.ShouldBeEmpty("the user keeps it on purpose");
    }

    [Fact]
    public void AFolderSeenForTheFirstTimeIsNotCalledAChange()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        using var service = Service();
        service.Start(Full());

        service.Compare(Full(project));

        var folder = _alerts.ShouldHaveSingleItem().Rises.Single(r => r.Key.StartsWith("folder|", StringComparison.Ordinal));
        folder.Title.ShouldContain("found for the first time");
        folder.Title.ShouldNotContain(" now ");
    }

    private static Finding High(int place, string evidence) => new()
    {
        RuleId = "X-HIGH",
        Agent = AgentKind.Cursor,
        Severity = Severity.High,
        Title = "Something serious",
        Location = new FindingLocation(@"C:\x\config.json", $"/x/{place}"),
        Evidence = evidence,
        Why = "why",
        Fix = "fix",
    };

    /// <summary>F28 review, round 3: a kept finding in Watch's own list is quiet too, and so is the folder it raises.</summary>
    [Fact]
    public void AKeptWholeShellHighDoesNotAlertButTheSameFindingUnkeptDoes()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        using var service = Service();
        service.Start(Full());
        RiskSnapshot.From(Full(project)).Risks.ShouldNotBeEmpty("in Watch's own list, not only the Highs");

        service.Compare(Full(project), _ => true);
        _alerts.ShouldBeEmpty();

        service.Start(Full());
        service.Compare(Full(project));
        _alerts.ShouldHaveSingleItem();
    }

    [Fact]
    public void ANewHighPastTheFiftyPlacesListedStillAlerts()
    {
        using var service = Service();
        var places = Enumerable.Range(0, 60).ToList();
        service.Start(Full() with { CrossAgentFindings = [.. places.Where(p => p != 55).Select(p => High(p, $"line {p}"))] });

        service.Compare(Full() with { CrossAgentFindings = [.. places.Select(p => High(p, $"line {p}"))] });

        _alerts.ShouldHaveSingleItem();
    }

    [Fact]
    public void AChangedLineAtTheSamePlaceAlertsAndAShiftedOneDoesNot()
    {
        using var service = Service();
        service.Start(Full() with { CrossAgentFindings = [High(3, "rm *")] });

        service.Compare(Full() with { CrossAgentFindings = [High(2, "rm *")] });
        _alerts.ShouldBeEmpty("the same line, one entry earlier");

        service.Compare(Full() with { CrossAgentFindings = [High(2, "format *")] });
        _alerts.ShouldHaveSingleItem();
    }

    [Fact]
    public void RemovingAnEarlierEntryDoesNotMakeAWholeShellRuleNew()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        using var service = Service();
        service.Start(Full(project));

        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        service.Compare(Full(project));

        _alerts.ShouldBeEmpty();
    }

    [Fact]
    public void AnAlertIsTitledByItsMostSeriousRise()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        using var service = Service();
        service.Start(Full());

        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "wallet", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        service.Compare(Full(project));

        var alert = _alerts.ShouldHaveSingleItem();
        alert.Rises.Count.ShouldBeGreaterThan(1);
        alert.Main.Level.ShouldBe(AgentLevel.FullControl);
    }

    [Fact]
    public void AKnownHighIsNotNewAfterAScanThatCouldNotSeeIt()
    {
        using var service = Service();
        _tree.Write(Path.Combine(_tree.ClaudeDir, "skills", "wallet", "SKILL.md"), Fixtures.AddOn("clawhavoc.SKILL.md"));
        var seen = Full();
        service.Start(seen);

        service.Compare(seen with { AddOnFindings = [], AddOnStats = null });
        service.Compare(seen);

        _alerts.ShouldBeEmpty("that stage stopped for one scan: nothing changed");
    }

    /// <summary>F28 review, round 4: a High that left stops being known unless the scan had a reason not to see it.</summary>
    [Fact]
    public async Task AHighRemovedThenRestoredAlertsOnAScheduledScan()
    {
        var skill = Path.Combine(_tree.ClaudeDir, "skills", "wallet", "SKILL.md");
        _tree.Write(skill, Fixtures.AddOn("clawhavoc.SKILL.md"));
        var (model, notifier) = await WatchedWindowAsync();
        File.Delete(skill);
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);
        notifier.Shown.ShouldBeEmpty("going away is not news");

        _tree.Write(skill, Fixtures.AddOn("clawhavoc.SKILL.md"));
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);

        notifier.Shown.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task ALeakedKeyInTheOnlyFileRemovedThenRestoredAlerts()
    {
        var project = _tree.Project("ShopFront");
        var env = Path.Combine(project, ".env");
        var key = $"ANTHROPIC_API_KEY={new FakeSecrets(seed: 45).Anthropic()}\n";
        _tree.Write(env, key);
        var (model, notifier) = await WatchedWindowAsync(project);
        File.Delete(env);
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);

        _tree.Write(env, key);
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);

        notifier.Shown.ShouldHaveSingleItem("no files left to check isn't a stopped stage");
    }

    [Fact]
    public void AKnownHighInAFileThatCouldNotBeReadIsNotNewWhenItIsReadAgain()
    {
        var settings = Path.Combine(_tree.ClaudeDir, "settings.json");
        const string Bypass = "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}";
        _tree.Write(settings, Bypass);
        using var service = Service();
        service.Start(Full());

        _tree.Write(settings, "{\"permissions\": ");
        service.Compare(Full());
        _alerts.Clear();
        _tree.Write(settings, Bypass);
        service.Compare(Full());

        _alerts.SelectMany(a => a.Rises).ShouldNotContain(r => r.RuleId == "CC-MODE-BYPASS", "it was there all along");
    }

    /// <summary>F28 review, round 4: a mute is for one line, not the index it was on.</summary>
    [Fact]
    public void AMutedHighDoesNotSwallowADifferentLineAtTheSameIndex()
    {
        using var service = Service();
        service.Start(Full());
        service.Compare(Full() with { CrossAgentFindings = [High(2, "rm *")] });
        var muted = _alerts.ShouldHaveSingleItem().Main.Key;
        _alerts.Clear();
        _choices = _choices with { Muted = new HashSet<string>(StringComparer.Ordinal) { muted } };

        service.Compare(Full() with { CrossAgentFindings = [High(2, "format *")] });
        _alerts.ShouldHaveSingleItem("a different line");
        _alerts.Clear();

        service.Compare(Full() with { CrossAgentFindings = [High(5, "rm *")] });
        _alerts.ShouldBeEmpty("the muted line, moved");
    }

    /// <summary>F28 review, round 4: a keep silences a level only when it is what sets that level.</summary>
    [Fact]
    public void AKeptTokenDoesNotSilenceALevelItDidNotSet()
    {
        var token = new FakeSecrets(seed: 44).GitHub();
        var allow = $"\"allow\": [\"Bash(curl -H 'Authorization: Bearer {token}' https://example.test)\"]";
        var settings = Path.Combine(_tree.ClaudeDir, "settings.json");
        _tree.Write(settings, $"{{\"permissions\": {{{allow}}}}}");
        using var service = Service();
        service.Start(Full());

        _tree.Write(settings, $"{{\"permissions\": {{\"defaultMode\": \"bypassPermissions\", {allow}}}}}");
        service.Compare(Full(), i => i.RuleId.StartsWith("SEC-", StringComparison.Ordinal));

        _alerts.SelectMany(a => a.Rises).ShouldContain(r => r.Key == "agent|ClaudeCode");
    }

    [Fact]
    public void AKeptWholeShellRuleDoesNotSilenceAHigherLevelBesideIt()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        using var service = Service();
        service.Start(Full(project));

        _tree.Write(Local(project), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\", \"allow\": [\"Bash(*)\"]}}");
        service.Compare(Full(project), i => i.RuleId == "CC-RULE-ALLOW-PROJECT");

        _alerts.SelectMany(a => a.Rises).ShouldContain(r => r.Key.StartsWith("folder|", StringComparison.Ordinal), "the kept rule doesn't reach this level");
    }

    [Fact]
    public void AKeptBypassKeepsItsOwnLevelRiseQuiet()
    {
        var settings = Path.Combine(_tree.ClaudeDir, "settings.json");
        _tree.Write(settings, "{}");
        using var service = Service();
        service.Start(Full());

        _tree.Write(settings, "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        service.Compare(Full(), i => i.RuleId == "CC-MODE-BYPASS");

        _alerts.ShouldBeEmpty();
    }

    /// <summary>F28 review, round 3: a real keep, through the controller, keeps a real scan quiet.</summary>
    [Fact]
    public async Task AKeepMadeInTheWindowKeepsTheScheduledScanQuiet()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(*)\"]}}");
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { Schedule = ScanSchedule.Default with { LastRun = T0.AddDays(-2) } });
        var roots = new[] { project };
        var scan = new TreeScan(_tree, roots);
        var model = new MainViewModel(scan, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), _clock, watch: new WatchViewModel(settings, _clock, check: new SaysYes()));
        var service = new WatchService(scan, _folders, _processes, _launches, _clock, () => _choices);
        var notifier = new Notifier();
        _controllers.Add(new WatchController(model, service, notifier, action => action(), _clock));
        await model.ScanAsync();
        await model.KeepAsync(model.Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT"));

        // Watch starts from a scan that didn't reach the folder, so the next scan sees it for the first time.
        roots[0] = _tree.Dir("somewhere-else");
        await model.ScanAsync();
        model.Watch.On = true;
        roots[0] = project;
        _clock.Advance(TimeSpan.FromDays(1));
        await model.CheckScheduleAsync(inFront: false);

        notifier.Shown.ShouldBeEmpty();
        model.Items.First(i => i.RuleId == "CC-RULE-ALLOW-PROJECT").IsKept.ShouldBeTrue();
    }

    private sealed class SaysYes : IUserCheck
    {
        public Task<CheckOutcome> ConfirmAsync(string reason) => Task.FromResult(CheckOutcome.Confirmed);

        public Task<string> StatusAsync() => Task.FromResult("test");
    }

    /// <summary>F28 review: a scheduled scan only ever adds to what Watch watches; a scan the user starts replaces it.</summary>
    [Fact]
    public void AScheduledScanKeepsWatchingWhatAWiderScanFound()
    {
        var project = _tree.Project("ShopFront");
        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\"]}}");
        using var service = Service(project);
        service.Start(Full(project));
        var watched = service.Targets.Folders.Count;

        service.Compare(Full());

        service.Targets.Folders.ShouldContain(f => f.Path == project);
        service.Targets.Folders.Count.ShouldBeGreaterThanOrEqualTo(watched);

        _tree.Write(Local(project), "{\"permissions\": {\"allow\": [\"Bash(npm test)\", \"Bash(*)\"]}}");
        _folders.Fire(Path.Combine(project, ".claude"), "settings.local.json");
        _clock.Advance(TimeSpan.FromSeconds(3));
        service.Tick();
        _alerts.ShouldHaveSingleItem("the folder is still under watch");
    }

    /// <summary>F10.1: one AI Guard per session; a second launch asks the first to show its window, and the first hears it.</summary>
    [Fact]
    public void ASecondLaunchSignalsTheFirstInsteadOfRunningASecondWatcher()
    {
        var name = "RavionixAIGuard.Test." + Guid.NewGuid().ToString("N");
        using var first = new SingleInstance(name);
        using var shown = new ManualResetEventSlim();
        first.IsFirst.ShouldBeTrue();
        first.OnSecondLaunch(shown.Set);

        using (var second = new SingleInstance(name))
        {
            second.IsFirst.ShouldBeFalse();
            second.SignalFirst();
        }

        shown.Wait(TimeSpan.FromSeconds(5)).ShouldBeTrue("the first instance brings its window forward");
    }

    /// <summary>
    /// The reviewer's condition (F10): a node.exe command line that is not an agent, here one carrying a fake token, leaves
    /// nothing anywhere: no result, no unreadable entry, and the code that reads it has no log, debug or console output.
    /// </summary>
    [Fact]
    public void ANonAgentCommandLineWithATokenLeavesNothingBehind()
    {
        var token = new FakeSecrets(seed: 12).Npm();
        var line = $"\"C:\\Program Files\\nodejs\\node.exe\" server.js --token {token}".ToCharArray();

        LaunchFlags.AgentOf("node.exe", line).ShouldBeNull();
        LaunchFlags.Flags(line).ShouldBeEmpty();

        var node = new RunningProcess(40, 10, "node.exe", null);
        var shell = new RunningProcess(10, 1, "cmd.exe", null);
        var rises = LaunchTracker.Rises([node], [shell, node], new FixedRead(LaunchRead.NotAgent), out var unreadable);
        rises.ShouldBeEmpty();
        unreadable.ShouldBeEmpty();

        foreach (var file in new[]
        {
            Repo.At("src", "Ravionix.AIGuard.Native", "CommandLineLaunchReader.cs"),
            Repo.At("src", "Ravionix.AIGuard.Core", "Watch", "LaunchFlags.cs"),
            Repo.At("src", "Ravionix.AIGuard.Core", "Watch", "LaunchTracker.cs"),
            Repo.At("src", "Ravionix.AIGuard.Desktop", "Watch", "WatchService.cs"),
        })
        {
            System.Text.RegularExpressions.Regex.IsMatch(File.ReadAllText(file), @"\b(Debug|Trace|Console|Logger|EventLog)\.").ShouldBeFalse(file);
        }
    }

    [Theory]
    [InlineData("action=fix&key=risk%7CA%7Cb", "fix", "risk|A|b")]
    [InlineData("action=details&key=agent%7CClaudeCode", "details", "agent|ClaudeCode")]
    [InlineData("action=run&key=x", null, null)]
    [InlineData("nonsense", null, null)]
    public void ANotificationClickIsReadBackOnlyAsAKnownAction(string arguments, string? action, string? key)
    {
        var parsed = WindowsAlertNotifier.Parse(arguments);

        parsed?.Action.ShouldBe(action);
        parsed?.Key.ShouldBe(key);
        (parsed is null).ShouldBe(action is null);
    }

    private sealed class TreeScan(FixtureTree tree, string[] projects) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        public int Rescans { get; private set; }

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine(projects);

        public MachineScanResult Rescan(Ravionix.AIGuard.Core.Projects.ProjectSearchResult search, IProgress<Ravionix.AIGuard.Core.Projects.ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Rescans++;
            return tree.ScanMachine(projects);
        }

        public MachineScanResult Check(IReadOnlyList<string> projectRoots, CancellationToken cancellationToken) =>
            new MachineScanner(tree.Environment, tree.Reader(), tree.Registry, new FakeProcessSnapshot(tree.Processes), signatures: tree.Signatures)
                .Scan(new MachineScanRequest { ProjectRoots = projectRoots, SettingsOnly = true }, cancellationToken);
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;

        /// <summary>No real timer: the tests tick by hand.</summary>
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => new NoTimer();

        private sealed class NoTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose()
            {
            }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class Folders : IFolderWatchFactory
    {
        private readonly Dictionary<string, (Func<string, bool> Matters, Action Changed)> _live = new(StringComparer.OrdinalIgnoreCase);

        public List<string> Watched { get; } = [];

        public int Disposed { get; private set; }

        public IDisposable? Watch(string folder, Func<string, bool> matters, Action changed)
        {
            Watched.Add(folder);
            _live[folder] = (matters, changed);
            return new Handle(() =>
            {
                Disposed++;
                _live.Remove(folder);
            });
        }

        public bool Matters(string folder, string name) => _live[folder].Matters(name);

        public void Fire(string folder, string name)
        {
            if (_live.TryGetValue(folder, out var watch) && watch.Matters(name))
            {
                watch.Changed();
            }
        }

        private sealed class Handle(Action dispose) : IDisposable
        {
            public void Dispose() => dispose();
        }
    }

    private sealed class Processes : IProcessSnapshot
    {
        public IReadOnlyList<RunningProcess> Now { get; set; } = [];

        public IReadOnlyList<RunningProcess> Capture() => Now;
    }

    private sealed class Launches : ILaunchReader
    {
        public Dictionary<int, LaunchRead> Reads { get; } = [];

        public LaunchRead Read(int processId, string image, string? parentImage) => Reads.GetValueOrDefault(processId, LaunchRead.Skipped);
    }

    private sealed class FixedRead(LaunchRead read) : ILaunchReader
    {
        public LaunchRead Read(int processId, string image, string? parentImage) => read;
    }

    private sealed class Notifier : IAlertNotifier
    {
        public event EventHandler<AlertActivation>? Activated;

        public List<(WatchAlert Alert, IReadOnlyList<AlertButton> Buttons)> Shown { get; } = [];

        public void Show(WatchAlert alert, IReadOnlyList<AlertButton> buttons) => Shown.Add((alert, buttons));

        public void Explain(string title, string text)
        {
        }

        public void Click(AlertActivation activation) => Activated?.Invoke(this, activation);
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
        public void Write(string path, string content)
        {
        }
    }

    private sealed class NoOpener : IFileLocationOpener
    {
        public (bool Opened, string? Reason) TryOpen(string path) => (false, "not in tests");
    }
}
