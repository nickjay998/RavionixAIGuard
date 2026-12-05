using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Protection;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F11: AI Guard protects itself. Every less safe action asks the user to confirm it's them (a fake check here) and a
/// "no" changes nothing and is listed; safer actions never ask. AI Guard's own records are signed: a changed undo list
/// shows a banner, takes Undo away from the changed records and makes no fix until reviewed. A heartbeat tells a
/// stopped-unseen Watch from a closed one. No prompt carries a secret.
/// </summary>
public sealed class ProtectionTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 21, 9, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();
    private readonly Check _check = new();

    public ProtectionTests() => _tree.InstallProgram(AgentKind.ClaudeCode);

    public void Dispose() => _tree.Dispose();

    private string Folder => Path.Combine(_tree.Environment.LocalAppData, "RavionixAIGuard");

    private Signer NewSigner() => new(new FixedKey(), _tree.Reader());

    private WatchViewModel Watch(IStartupTask? startup = null) =>
        new(new WatchSettingsStore(Path.Combine(Folder, WatchSettingsStore.FileName), _tree.Reader(), NewSigner()), new Clock(T0), startup, _check);

    private static RiskRise Rise(string title = "ShopFront lets Claude run any command without asking") =>
        new("risk|CC-RULE-ALLOW-PROJECT|X", title, "Any Bash command runs without asking.", AgentLevel.FullControl, null, "CC-RULE-ALLOW-PROJECT");

    // ---- Less safe actions are gated --------------------------------------------------------------

    [Fact]
    public async Task EveryLessSafeWatchActionAsksAndANoChangesNothingAndIsListed()
    {
        var startup = new Startup(enabled: true);
        var watch = Watch(startup);
        watch.On = true;
        var alert = watch.Add(WatchAlert.For([Rise()], watch.Choices, T0)!, new RelayCommand(() => { }, () => true), null, string.Empty);
        _check.Answer = CheckOutcome.NotConfirmed;

        (await watch.TurnOffAsync()).ShouldBeFalse();
        watch.On.ShouldBeTrue();
        (await watch.PauseAsync(TimeSpan.FromHours(1))).ShouldBeFalse();
        watch.IsPaused.ShouldBeFalse();
        (await watch.MuteAsync(Rise())).ShouldBeFalse();
        watch.Muted.ShouldBeEmpty();
        (await watch.KeepAsync(alert)).ShouldBeFalse();
        watch.Alerts.ShouldHaveSingleItem();
        watch.StartWithWindows = false;
        await Task.Yield();
        startup.Enabled.ShouldBeTrue();

        _check.Reasons.ShouldBe(
        [
            "Confirm it's you to turn Watch off",
            "Confirm it's you to pause watching for 1 hour",
            "Confirm it's you to stop being told about \"ShopFront lets Claude run any command without asking\"",
            "Confirm it's you to keep \"ShopFront lets Claude run any command without asking\"",
            "Confirm it's you to stop AI Guard starting with Windows",
        ]);
        watch.Blocked.Count.ShouldBe(5);
        watch.Blocked[0].What.ShouldBe("Blocked: not confirmed: stop AI Guard starting with Windows");
        Watch().Blocked.Count.ShouldBe(5, "the blocked list is kept");

        _check.Answer = CheckOutcome.Confirmed;
        (await watch.TurnOffAsync()).ShouldBeTrue();
        watch.On.ShouldBeFalse();
    }

    [Fact]
    public async Task SaferActionsNeverAsk()
    {
        var startup = new Startup(enabled: false);
        var watch = Watch(startup);

        watch.On = true;
        _check.Answer = CheckOutcome.Confirmed;
        await watch.PauseAsync(TimeSpan.FromHours(1));
        var asked = _check.Reasons.Count;
        watch.Resume();
        watch.StartWithWindows = true;
        await Task.Yield();
        watch.Add(WatchAlert.For([Rise()], watch.Choices, T0)!, new RelayCommand(() => { }, () => true), null, string.Empty);

        _check.Reasons.Count.ShouldBe(asked, "Watch on, resume, Start with Windows on and a new alert never ask");
        startup.Enabled.ShouldBeTrue();
    }

    [Fact]
    public async Task UndoAsksFirstAndANoLeavesTheFixInPlace()
    {
        var settings = Path.Combine(_tree.ClaudeDir, "settings.json");
        _tree.Write(settings, "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");
        var fixes = new SettingsFixService(_tree.Environment, new Clock(T0), NewSigner());
        var vm = new MainViewModel(new TreeScanner(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), new Clock(T0), fixes, new Yes(), Watch());
        await vm.ScanAsync();
        vm.Items.Single(i => i.RuleId == "CC-MODE-BYPASS").ActionCommand!.Execute(null);
        File.ReadAllText(settings).ShouldContain("\"default\"");
        vm.SelectedFix = vm.Fixes.ShouldHaveSingleItem();

        _check.Answer = CheckOutcome.NotConfirmed;
        vm.UndoCommand.Execute(null);
        await Task.Yield();

        File.ReadAllText(settings).ShouldContain("\"default\"", customMessage: "not undone without the user");
        vm.Status.ShouldBe("Not confirmed, so nothing was undone.");
        _check.Reasons.ShouldContain("Confirm it's you to undo \"Make Claude Code ask first again\"");
        vm.Watch.Blocked.ShouldHaveSingleItem();

        _check.Answer = CheckOutcome.ConfirmedByTyping;
        vm.UndoCommand.Execute(null);
        await Task.Yield();
        File.ReadAllText(settings).ShouldContain("bypassPermissions");
    }

    [Fact]
    public async Task NoPromptCarriesASecret()
    {
        var token = new FakeSecrets(seed: 31).OpenAi();
        var watch = Watch();
        watch.On = true;
        _check.Answer = CheckOutcome.NotConfirmed;

        await watch.MuteAsync(Rise($"curl -H 'Authorization: Bearer {token}' was approved"));

        _check.Reasons.ShouldHaveSingleItem().ShouldNotContain(token[^12..]);
        watch.Blocked.ShouldHaveSingleItem().What.ShouldNotContain(token[^12..]);
        File.ReadAllText(Path.Combine(Folder, WatchSettingsStore.FileName)).ShouldNotContain(token[^12..]);
    }

    // ---- Records changed outside the app ----------------------------------------------------------

    [Fact]
    public async Task AChangedUndoListShowsTheBannerTakesUndoAwayAndMakesNoFixUntilReviewed()
    {
        var settings = Path.Combine(_tree.ClaudeDir, "settings.json");
        _tree.Write(settings, "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");
        var fixes = new SettingsFixService(_tree.Environment, new Clock(T0), NewSigner());
        var vm = new MainViewModel(new TreeScanner(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), new Clock(T0), fixes, new Yes(), Watch());
        await vm.ScanAsync();
        vm.Items.Single(i => i.RuleId == "CC-MODE-BYPASS").ActionCommand!.Execute(null);
        fixes.Integrity().Changed.ShouldBeFalse();

        // Something running as the user edits the undo list: the record's undo would now restore another value.
        var journal = Path.Combine(Folder, FixJournal.FileName);
        File.WriteAllText(journal, File.ReadAllText(journal).Replace("bypassPermissions", "acceptEdits", StringComparison.Ordinal));

        var integrity = fixes.Integrity();
        integrity.Changed.ShouldBeTrue();
        integrity.Untrusted.ShouldHaveSingleItem();
        vm.Protection.CheckRecords();
        vm.Protection.HasBanner.ShouldBeTrue();
        vm.Protection.BannerText.ShouldStartWith("AI Guard's records were changed outside the app at ");
        await vm.ScanAsync();
        vm.Fixes.ShouldHaveSingleItem().CanUndo.ShouldBeFalse();
        fixes.Undo(integrity.Untrusted.Single()).Message.ShouldBe(SettingsFixService.ChangedMessage);
        _tree.Write(settings, "{\n  \"skipDangerousModePermissionPrompt\": true\n}\n");
        await vm.ScanAsync();
        var result = _tree.ScanMachine();
        var skip = Ravionix.AIGuard.Core.Risk.RiskEngine.Build(result).Items.Single(i => i.RuleId == "CC-SKIP-DANGER-PROMPT");
        fixes.Apply(fixes.OfferFor(skip, result)!.Plan!).Message.ShouldBe(SettingsFixService.ChangedMessage, "read-only until reviewed");

        // Reviewing asks first; then fixes work again, and the changed record still has no Undo.
        _check.Answer = CheckOutcome.Confirmed;
        vm.Protection.ReviewCommand.Execute(null);
        await Task.Yield();
        fixes.Integrity().Changed.ShouldBeFalse();
        fixes.Integrity().Untrusted.ShouldBe(integrity.Untrusted);
        vm.Protection.HasBanner.ShouldBeFalse();
        vm.Fixes.ShouldHaveSingleItem().CanUndo.ShouldBeFalse();
        _check.Reasons.ShouldContain("Confirm it's you to accept AI Guard's changed records");
    }

    [Fact]
    public async Task AChangedWatchChoicesFileIsReportedAndItsQuietingPartsAreDropped()
    {
        var watch = Watch();
        watch.On = true;
        await watch.MuteAsync(Rise());
        var path = Path.Combine(Folder, WatchSettingsStore.FileName);
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"on\": true", "\"on\": false", StringComparison.Ordinal));

        var again = Watch();

        again.ChangedOutsideAt.ShouldNotBeNull();
        again.Muted.ShouldBeEmpty("what could quiet AI Guard is not trusted");
    }

    [Fact]
    public void TheHeartbeatTellsAStopFromAClose()
    {
        var beat = new Heartbeat(Path.Combine(Folder, Heartbeat.FileName), NewSigner(), _tree.Reader());

        beat.Beat(watchOn: true, T0);
        beat.Last().ShouldBe((T0, false), "on and not closed: stopped without the user closing it");

        beat.Stopped(T0.AddMinutes(5));
        beat.Last().StoppedAt.ShouldBeNull("closed by the user");

        beat.Beat(watchOn: false, T0.AddMinutes(6));
        beat.Last().StoppedAt.ShouldBeNull("Watch off is not watching");

        beat.Beat(watchOn: true, T0.AddMinutes(7));
        File.WriteAllText(beat.Path, File.ReadAllText(beat.Path).Replace("\"clean\":false", "\"clean\":true", StringComparison.Ordinal));
        beat.Last().Changed.ShouldBeTrue("an edited heartbeat is itself a change");
    }

    [Fact]
    public void TheFirstRunTrustsTheUndoListOnceAndSignsIt()
    {
        var signer = NewSigner();
        var journal = Path.Combine(Folder, FixJournal.FileName);
        Directory.CreateDirectory(Folder);
        File.WriteAllText(journal, "{\"version\":1,\"fixes\":[]}");
        var fixes = new SettingsFixService(_tree.Environment, new Clock(T0), signer);

        fixes.Integrity().Changed.ShouldBeFalse();
        File.Exists(journal + Signer.Suffix).ShouldBeTrue();
        File.WriteAllText(journal, "{\"version\":1,\"fixes\":[] }");
        fixes.Integrity().Changed.ShouldBeTrue();
    }

    /// <summary>F11.1 (Advisor): the typed word stops mistakes, not an AI driving the screen; the window says so wherever it is used.</summary>
    [Fact]
    public async Task WithoutHelloThePanelAndTheDialogSayTheTypedWordDoesNotStopAnAi()
    {
        var vm = new MainViewModel(new TreeScanner(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), new Clock(T0), null, null, Watch());
        await vm.Protection.RefreshAsync();
        vm.Protection.HelloMissing.ShouldBeTrue("the test check has no Windows Hello");

        var ready = new MainViewModel(new TreeScanner(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), new Clock(T0), null, null,
            new WatchViewModel(new MemoryWatchSettings(), new Clock(T0), null, new HelloCheck()));
        await ready.Protection.RefreshAsync();
        ready.Protection.HelloMissing.ShouldBeFalse();

        var dialog = File.ReadAllText(Architecture.Repo.At("src", "Ravionix.AIGuard.Desktop", "TypedConfirmDialog.xaml"));
        var window = File.ReadAllText(Architecture.Repo.At("src", "Ravionix.AIGuard.Desktop", "MainWindow.xaml"));
        dialog.ShouldContain(ProtectionViewModel.TypedWarning);
        window.ShouldContain(ProtectionViewModel.TypedWarning);
        window.ShouldContain("Visibility=\"{Binding HelloMissing, Converter={StaticResource ShowWhenTrue}}\"");
        dialog.ShouldContain("Settings → Accounts → Sign-in options");
    }

    private sealed class HelloCheck : IUserCheck
    {
        public Task<CheckOutcome> ConfirmAsync(string reason) => Task.FromResult(CheckOutcome.Confirmed);

        public Task<string> StatusAsync() => Task.FromResult("Windows Hello is on.");

        public Task<bool> HelloReadyAsync() => Task.FromResult(true);
    }

    [Fact]
    public async Task TheStatusSaysWhenHelloIsNotSetUp()
    {
        (await new NoUserCheck().StatusAsync()).ShouldNotBeEmpty();
        ProtectionViewModel.DetectNote.ShouldContain("can't stop a program running as you");
        ProtectionViewModel.AccountHelp.ShouldContain("AI Guard does not create accounts or change Windows settings");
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

    private sealed class Startup(bool enabled) : IStartupTask
    {
        public bool Enabled { get; private set; } = enabled;

        public Task<bool> TrySetAsync(bool enabled)
        {
            Enabled = enabled;
            return Task.FromResult(true);
        }
    }

    private sealed class FixedKey : IIntegrityKey
    {
        private readonly byte[] _key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

        public byte[] Key() => _key;
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class TreeScanner(FixtureTree tree) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();
    }

    private sealed class Yes : IConfirmService
    {
        public bool Confirm(string title, string message) => true;

        public bool ConfirmFix(FixPreviewViewModel preview) => true;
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
