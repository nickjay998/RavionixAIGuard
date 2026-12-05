using System.Xml.Linq;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Tests.Architecture;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F28 (Advisor, owner's hands-on test of f59bdd0): the robot's "Scan now"; a light refresh after the tray and alerts
/// with no full-screen scan view; "Apply all the rest" in the Fix-all walk, one list and one Windows Hello, never a
/// change the user didn't see listed; and Live mode bubbles that name every session acting without asking.
/// </summary>
public sealed class ScanUxTests : IDisposable
{
    private const string Risky = "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"},\n  \"skipDangerousModePermissionPrompt\": true\n}\n";

    private readonly FixtureTree _tree = new();
    private readonly Check _check = new();

    public ScanUxTests() => _tree.InstallProgram(AgentKind.ClaudeCode);

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private MainViewModel Model(IScanService scanner, IConfirmService? confirm = null) => new(
        scanner, new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
        confirm is null ? null : new SettingsFixService(_tree.Environment, TimeProvider.System), confirm,
        new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System, check: _check));

    // ---- 1. The robot's menu ------------------------------------------------------------------------

    [Fact]
    public void TheRobotMenuStartsWithScanNowAndOpenAndKeepsItsOtherItems()
    {
        var menu = XDocument.Parse(File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "RobotWindow.xaml")))
            .Descendants().Single(e => e.Name.LocalName == "ContextMenu").Elements().Where(e => e.Name.LocalName is "MenuItem" or "Separator").ToList();

        ((string?)menu[0].Attribute("Command")).ShouldBe("{Binding ScanNowCommand}");
        menu[0].ToString().ShouldContain("Value=\"_Scan now\"");
        menu[0].ToString().ShouldContain("Value=\"Scanning…\"");
        ((string?)menu[1].Attribute("Header")).ShouldBe("_Open AI Guard");
        menu[2].Name.LocalName.ShouldBe("Separator");
        menu.Skip(3).Select(m => (string?)m.Attribute("Header")).ShouldBe(["Hide for 1 _hour", "Hide until _tomorrow", null, "Robot _settings…", "Turn _off the desktop robot"]);
    }

    [Fact]
    public async Task ScanNowOpensTheWindowRunsTheChosenTypeAndIsOffWhileAScanRuns()
    {
        var scanner = new Gated(_tree);
        var vm = Model(scanner);
        var opened = 0;
        vm.WindowRequested += (_, _) => opened++;
        vm.Scope.Type = ScanType.Full;

        vm.ScanNowCommand.Execute(null);
        await scanner.Idle();

        opened.ShouldBe(1);
        scanner.Scopes.ShouldHaveSingleItem().Type.ShouldBe(ScanType.Full, "the type the user chose");

        scanner.Hold();
        vm.ReleaseForTray();
        var restore = vm.RestoreFromTrayAsync();
        await scanner.Started();
        vm.ScanNowCommand.CanExecute(null).ShouldBeFalse("Scanning…");
        scanner.Let();
        await restore;
        vm.ScanNowCommand.CanExecute(null).ShouldBeTrue();
    }

    // ---- 2. A light refresh -------------------------------------------------------------------------

    [Fact]
    public async Task BackFromTheTrayIsALightRefreshWithoutTheScanView()
    {
        _tree.Write(UserSettings, Risky);
        var scanner = new Gated(_tree);
        var vm = Model(scanner);
        await vm.ScanAsync();
        vm.SeeResultsCommand.Execute(null);
        vm.ReleaseForTray();

        scanner.Hold();
        var restore = vm.RestoreFromTrayAsync();
        await scanner.Started();

        vm.IsScanning.ShouldBeTrue();
        vm.IsScanViewOpen.ShouldBeFalse("not the full-screen scan view");
        vm.RefreshText.ShouldBe("Refreshing…");
        vm.ShowStart.ShouldBeFalse();
        scanner.Let();
        await restore;

        vm.RefreshText.ShouldBeEmpty();
        vm.IsScanViewOpen.ShouldBeFalse("no Scan complete screen after a refresh");
        vm.Items.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task AnAlertRefreshKeepsTheResultsVisibleAndAUserScanKeepsTheFullView()
    {
        _tree.Write(UserSettings, Risky);
        var scanner = new Gated(_tree);
        var vm = Model(scanner);
        await vm.ScanAsync();
        vm.IsScanViewOpen.ShouldBeTrue("a scan the user started ends on Scan complete");
        vm.SeeResultsCommand.Execute(null);
        var shown = vm.Items.Count;

        scanner.Hold();
        var rise = new RiskRise("k", "t", "w", AgentLevel.FullControl, null, "CC-MODE-BYPASS");
        var open = vm.OpenAlertAsync(rise, fix: false);
        await scanner.Started();

        vm.Items.Count.ShouldBe(shown, "the results stay until the new ones replace them");
        vm.IsScanViewOpen.ShouldBeFalse();
        vm.RefreshText.ShouldBe("Refreshing…");
        scanner.Let();
        await open;
        vm.SelectedItem.ShouldNotBeNull().RuleId.ShouldBe("CC-MODE-BYPASS");
    }

    // ---- 4. Apply all the rest ----------------------------------------------------------------------

    [Fact]
    public async Task ApplyAllTheRestListsEveryRemainingChangeAsksHelloOnceAndKeepsUndoPerFix()
    {
        _tree.Write(UserSettings, Risky);
        var confirm = new Confirming { RestAtFirst = true };
        var vm = Model(new Gated(_tree), confirm);
        await vm.ScanAsync();
        var total = vm.FixableCount;
        total.ShouldBeGreaterThanOrEqualTo(2);

        await vm.FixAllAsync();

        confirm.Previews.ShouldHaveSingleItem().HasRest.ShouldBeTrue();
        confirm.Previews[0].RestCount.ShouldBe(total, "this fix and every one after it");
        var first = confirm.Batches[0];
        first.Rows.Count.ShouldBe(total);
        first.Rows.ShouldAllBe(r => r.Apply, "ticked by default");
        first.Rows.ShouldAllBe(r => r.Change.Length > 0 && r.FilePath == UserSettings);
        _check.Reasons.ShouldContain($"Confirm it's you to apply {total} fixes at once");
        _check.Reasons.Count(r => r.Contains("at once", StringComparison.Ordinal)).ShouldBe(confirm.Batches.Count, "one Windows Hello per list");

        var text = File.ReadAllText(UserSettings);
        text.ShouldNotContain("bypassPermissions");
        text.ShouldNotContain("\"skipDangerousModePermissionPrompt\": true");
        vm.Fixes.Count.ShouldBe(total, "each change is its own fix with its own Undo");
        vm.Fixes.ShouldAllBe(f => f.CanUndo);
        var listed = confirm.Batches.SelectMany(b => b.Rows).Select(r => r.Title).ToHashSet();
        vm.Fixes.ShouldAllBe(f => listed.Contains(f.Title), "nothing the user didn't see listed");
    }

    [Fact]
    public async Task AnUntickedChangeIsLeftAndANoFromHelloChangesNothing()
    {
        _tree.Write(UserSettings, Risky);
        var confirm = new Confirming { RestAtFirst = true, Untick = r => r.RuleId == "CC-SKIP-DANGER-PROMPT" };
        var vm = Model(new Gated(_tree), confirm);
        await vm.ScanAsync();

        await vm.FixAllAsync();

        var text = File.ReadAllText(UserSettings);
        text.ShouldNotContain("bypassPermissions");
        text.ShouldContain("\"skipDangerousModePermissionPrompt\": true");
        confirm.Batches.Skip(1).SelectMany(b => b.Rows).ShouldNotContain(r => r.RuleId == "CC-SKIP-DANGER-PROMPT", "an unticked change is not offered again");

        _tree.Write(UserSettings, Risky);
        var again = Model(new Gated(_tree), new Confirming { RestAtFirst = true });
        await again.ScanAsync();
        var undoable = again.Fixes.Count;
        _check.Answer = CheckOutcome.NotConfirmed;
        await again.FixAllAsync();
        File.ReadAllText(UserSettings).ShouldBe(Risky);
        again.Fixes.Count.ShouldBe(undoable, "no new fix");
        again.Status.ShouldBe("Not confirmed, so nothing more was changed.");
    }

    [Fact]
    public async Task ThePreviewOffersTheRestOnlyInTheWalkAndTheListDefaultsToCancel()
    {
        _tree.Write(UserSettings, Risky);
        var single = new Confirming();
        var one = Model(new Gated(_tree), single);
        await one.ScanAsync();
        one.SelectedItem = one.Items.First(i => i.HasOneClickFix);
        one.FixCommand.Execute(null);
        single.Previews.ShouldHaveSingleItem().HasRest.ShouldBeFalse("a single fix has no rest");

        _tree.Write(UserSettings, Risky);
        var walk = new Confirming();
        var vm = Model(new Gated(_tree), walk);
        await vm.ScanAsync();
        await vm.FixAllAsync();
        walk.Previews[0].HasRest.ShouldBeTrue();
        walk.Previews[^1].HasRest.ShouldBeFalse("the last one is just Apply");
        walk.Batches.ShouldBeEmpty("one at a time unless the user asks for the rest");

        var dialog = XDocument.Parse(File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "BatchFixDialog.xaml")));
        var cancel = dialog.Descendants().Single(e => (string?)e.Attribute("Content") == "_Cancel");
        ((string?)cancel.Attribute("IsDefault")).ShouldBe("True");
        ((string?)cancel.Attribute("IsCancel")).ShouldBe("True");
        File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "BatchFixDialog.xaml")).ShouldContain("{Binding Change, Mode=OneWay}");
    }

    // ---- 6. Several Live mode sessions ---------------------------------------------------------------

    private static LiveModeMessage Msg(char session, string mode, string folder) => new("PreToolUse", mode, new string(session, 16), folder, "Bash");

    [Fact]
    public void TheTrackerKnowsEverySessionActingWithoutAskingFromMemoryOnly()
    {
        var tracker = new LiveModeTracker();
        var t0 = DateTimeOffset.UnixEpoch;
        tracker.Observe(Msg('A', "auto", @"E:\AI-PROJECTS\Advisor\RavionixAIGuard"), t0);
        tracker.Observe(Msg('B', "bypassPermissions", "%USERPROFILE%"), t0.AddMinutes(1));
        tracker.Observe(Msg('C', "default", @"D:\work"), t0.AddMinutes(2));

        var active = tracker.Active(t0.AddMinutes(3));
        active.Select(s => s.Session[0]).ShouldBe(['B', 'A'], "most recent switch first; a session that asks isn't listed");
        active[1].Since.ShouldBe(t0);
        tracker.Observe(Msg('A', "auto", @"E:\AI-PROJECTS\Advisor\RavionixAIGuard"), t0.AddMinutes(5));
        tracker.Active(t0.AddMinutes(6)).Single(s => s.Session[0] == 'A').Since.ShouldBe(t0, "still the same switch");

        tracker.Observe(Msg('B', "plan", "%USERPROFILE%"), t0.AddMinutes(7));
        tracker.Active(t0.AddMinutes(8)).ShouldHaveSingleItem().Session[0].ShouldBe('A');
        tracker.Active(t0.AddMinutes(5) + LiveModeTracker.QuietFor).ShouldBeEmpty("a session not heard from for two hours has likely ended");
    }

    [Theory]
    [InlineData("%USERPROFILE%", @"C:\Users\alice", @"your user folder (C:\Users\alice)")]
    [InlineData("%USERPROFILE%/code/shop", @"C:\Users\alice", @"C:\Users\alice\code\shop")]
    [InlineData(@"E:\AI-PROJECTS\Advisor\RavionixAIGuard", @"C:\Users\alice", @"E:\AI-PROJECTS\Advisor\RavionixAIGuard")]
    [InlineData(@"E:\AI-PROJECTS\some-very-long-folder-name\another-long-folder\RavionixAIGuard", @"C:\Users\alice", @"E:\AI-PROJECTS\…\RavionixAIGuard")]
    public void AFolderReadsWholeOrShortenedInTheMiddleAndTheHomeFolderIsNamed(string folder, string profile, string expected)
    {
        LiveFolders.Shortened(folder, profile).ShouldBe(expected);
        LiveFolders.Shortened(folder, profile).Length.ShouldBeLessThanOrEqualTo(LiveFolders.BubbleWidth + "your user folder ()".Length);
        LiveFolders.Full(folder, profile).ShouldNotContain("%USERPROFILE%");
        LiveFolders.Full(folder, profile).ShouldNotContain("/");
    }

    [Fact]
    public void TwoSessionsGiveOneBubbleNamingBothAndGotItAnswersForAll()
    {
        const string Profile = @"C:\Users\alice";
        Func<string, (string, string)> folder = f => (LiveFolders.Shortened(f, Profile), LiveFolders.Full(f, Profile));
        var tracker = new LiveModeTracker(f => LiveFolders.Shortened(f, Profile));
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System);
        var surface = new Surface();
        var alerts = new RobotAlerts(watch, surface, () => { }, _ => { }, () => tracker.Active(DateTimeOffset.UnixEpoch.AddMinutes(5)), folder);

        var first = tracker.Observe(Msg('A', "auto", @"E:\AI-PROJECTS\Advisor\RavionixAIGuard"), DateTimeOffset.UnixEpoch)!.Alert!;
        var shownFirst = watch.Add(first, new RelayCommand(() => { }, () => true), null, string.Empty);
        alerts.Notify(first, shownFirst);
        surface.Shown!.Title.ShouldBe("Claude Code is acting without asking you", "one session: today's title");
        surface.Shown.Text.ShouldContain("\nE:\\AI-PROJECTS\\Advisor\\RavionixAIGuard\n", customMessage: "the folder on its own line");
        surface.Shown.Detail.ShouldBe(@"E:\AI-PROJECTS\Advisor\RavionixAIGuard");

        var second = tracker.Observe(Msg('B', "auto", "%USERPROFILE%"), DateTimeOffset.UnixEpoch.AddMinutes(1))!.Alert!;
        second.Why.ShouldContain($"in your user folder ({Profile})", customMessage: "never %USERPROFILE% or ~");
        var shownSecond = watch.Add(second, new RelayCommand(() => { }, () => true), null, string.Empty);
        alerts.Notify(second, shownSecond);

        var notice = surface.Shown!;
        notice.Title.ShouldBe("2 Claude Code sessions are acting without asking you");
        notice.Text.ShouldContain($"• your user folder ({Profile}) (auto)");
        notice.Text.ShouldContain(@"• E:\AI-PROJECTS\Advisor\RavionixAIGuard (auto)");
        notice.Buttons.Select(b => b.Label).ShouldBe(["Got it", "See the sessions"]);

        surface.Answer!(RobotAnswer.GotIt);
        watch.HasSeriousAlert.ShouldBeFalse("Got it answers for every session named");
    }

    [Fact]
    public void FourSessionsNameThreeAndCountTheRest()
    {
        var sessions = Enumerable.Range(0, 4).Select(i => new LiveSession(new string((char)('A' + i), 16), $@"D:\p{i}", "auto", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)).ToList();
        var notice = RobotNotices.ForLiveSessions(sessions, sound: false, f => (f, f));
        notice.Text.Split('\n').Count(l => l.StartsWith('•')).ShouldBe(3);
        notice.Text.ShouldContain("+1 more");
        notice.Detail.Split('\n').Length.ShouldBe(4, "every full path in the tooltip");
    }

    [Fact]
    public void TheProtectionPageListsTheSessionsWithAskMeFirstEach()
    {
        var vm = Model(new Gated(_tree));
        var asked = new List<string>();
        var sessions = new[]
        {
            new LiveSession(new string('A', 16), @"E:\work", "auto", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch),
            new LiveSession(new string('B', 16), "%USERPROFILE%", "bypassPermissions", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch),
        };

        vm.ShowLiveSessions(sessions, f => (LiveFolders.Shortened(f, @"C:\Users\me"), LiveFolders.Full(f, @"C:\Users\me")), s => s[0] == 'B', asked.Add);

        vm.LiveSessionsText.ShouldBe("2 Claude Code sessions are acting without asking you:");
        vm.LiveSessions[0].Line.ShouldStartWith("Auto mode since ");
        vm.LiveSessions[1].Folder.ShouldBe(@"your user folder (C:\Users\me)");
        vm.LiveSessions[1].CanAskFirst.ShouldBeFalse("already asking");
        vm.LiveSessions[0].AskFirstCommand!.Execute(null);
        asked.ShouldBe([new string('A', 16)]);
        vm.LiveSessions[0].Asking.ShouldBeTrue();
        vm.LiveSessions[0].Line.ShouldEndWith("Claude asks first here");

        vm.ShowLiveSessions([], f => (f, f), _ => false, null);
        vm.HasLiveSessions.ShouldBeFalse();
    }

    // ---- Fakes ----------------------------------------------------------------------------------------

    /// <summary>Scans the fixture tree; a re-read can be held until the test lets it go.</summary>
    private sealed class Gated(FixtureTree tree) : IScanService, IDisposable
    {
        private readonly SemaphoreSlim _go = new(0);
        private TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _hold;
        private int _running;

        public List<ScanScope> Scopes { get; } = [];

        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();

        public MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _running);
            Scopes.Add(scope);
            var result = tree.ScanMachine();
            Interlocked.Decrement(ref _running);
            return result;
        }

        public MachineScanResult Rescan(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
        {
            if (_hold)
            {
                _started.TrySetResult();
                _go.Wait(cancellationToken);
            }

            return tree.ScanMachine();
        }

        public void Dispose() => _go.Dispose();

        public void Hold()
        {
            _hold = true;
            _started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public Task Started() => _started.Task.WaitAsync(TimeSpan.FromSeconds(30));

        public void Let()
        {
            _hold = false;
            _go.Release();
        }

        public async Task Idle()
        {
            for (var i = 0; i < 300 && (Scopes.Count == 0 || Volatile.Read(ref _running) > 0); i++)
            {
                await Task.Delay(20);
            }

            await Task.Delay(50);
        }
    }

    private sealed class Confirming : IConfirmService
    {
        public bool RestAtFirst { get; init; }

        public Func<BatchFixRow, bool>? Untick { get; init; }

        public List<FixPreviewViewModel> Previews { get; } = [];

        public List<BatchFixViewModel> Batches { get; } = [];

        public bool Confirm(string title, string message) => true;

        public bool ConfirmFix(FixPreviewViewModel preview)
        {
            Previews.Add(preview);
            if (RestAtFirst && Previews.Count == 1)
            {
                preview.ChooseRest();
                return false;
            }

            return true;
        }

        public bool ConfirmBatch(BatchFixViewModel batch)
        {
            Batches.Add(batch);
            foreach (var row in batch.Rows.Where(r => Untick?.Invoke(r) == true))
            {
                row.Apply = false;
            }

            return true;
        }
    }

    private sealed class Surface : IRobotSurface
    {
        public RobotNotice? Shown { get; private set; }

        public Action<RobotAnswer>? Answer { get; private set; }

        public void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered)
        {
            Shown = notice;
            Answer = answered;
        }

        public void HideNotice()
        {
        }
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
