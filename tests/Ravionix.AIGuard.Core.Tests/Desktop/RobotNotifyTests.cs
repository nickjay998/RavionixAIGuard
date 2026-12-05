using System.Windows.Input;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F21c: Watch's alerts from the desktop robot. Serious alerts turn it red (and play the Windows sound when chosen);
/// check-soon ones get a bubble only; good-to-know ones go to History only. The bubble's words and buttons follow the
/// chosen style, and every answer uses Watch's own actions: "No, undo it" only opens the fix preview, "Ignore" is the
/// existing "don't tell me again" list, Keep asks Windows Hello, and "Got it" and a kept change are logged in History.
/// </summary>
public sealed class RobotNotifyTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 27, 20, 0, 0, TimeSpan.Zero);

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private static WatchAlert Alert(AgentLevel level, string title = "Claude Code changed its permissions") =>
        WatchAlert.For([new RiskRise("agent|ClaudeCode", title, "It can now run any command without asking you.", level, null, null)],
            new WatchChoices(true, null, new HashSet<string>(StringComparer.Ordinal)), T0)!;

    [Theory]
    [InlineData(AgentLevel.FullControl, AlertTier.Serious)]
    [InlineData(AgentLevel.ALotOfFreedom, AlertTier.Serious)]
    [InlineData(AgentLevel.SomeFreedom, AlertTier.CheckSoon)]
    [InlineData(AgentLevel.AsksFirst, AlertTier.GoodToKnow)]
    [InlineData(AgentLevel.CantTell, AlertTier.GoodToKnow)]
    public void AnAlertMattersAsMuchAsTheFreedomItGives(AgentLevel level, AlertTier tier)
    {
        RobotNotices.TierOf(Alert(level)).ShouldBe(tier);
    }

    [Fact]
    public void AskMeAsksWhetherToKeepTheChange()
    {
        var notice = RobotNotices.For(Alert(AgentLevel.FullControl), RobotStyle.Ask, sound: true, hasFix: true)!;

        notice.Title.ShouldBe("Claude Code changed its permissions");
        notice.Text.ShouldBe("It can now run any command without asking you. Keep this change?");
        notice.Buttons.Select(b => (b.Label, b.Answer, b.Primary)).ShouldBe([("Yes, keep it", RobotAnswer.Keep, false), ("No, undo it", RobotAnswer.Undo, true), ("Ignore", RobotAnswer.Ignore, false)], "the safer choice leads");
        (notice.ShowBubble, notice.TurnRed, notice.PlaySound, notice.StaysUntilAnswered).ShouldBe((true, true, true, true));

        RobotNotices.For(Alert(AgentLevel.FullControl), RobotStyle.Ask, true, hasFix: false)!.Buttons[1].ShouldBe(new RobotButton("See details", RobotAnswer.Details, Primary: true), "nothing to undo: it offers the details, first");
    }

    [Fact]
    public void JustTellMeAndColourOnly()
    {
        var tell = RobotNotices.For(Alert(AgentLevel.FullControl), RobotStyle.Tell, true, true)!;
        tell.Buttons.Select(b => (b.Label, b.Primary)).ShouldBe([("Got it", true), ("Ignore", false)]);
        (tell.ShowBubble, tell.TurnRed, tell.StaysUntilAnswered).ShouldBe((true, true, false), "it hides by itself");

        var colour = RobotNotices.For(Alert(AgentLevel.FullControl), RobotStyle.ColourOnly, true, true)!;
        (colour.ShowBubble, colour.TurnRed, colour.Buttons.Count).ShouldBe((false, true, 0));
        colour.Spoken.ShouldBe("Claude Code changed its permissions. It can now run any command without asking you.", "pointing at the robot shows this");
    }

    [Theory]
    [InlineData(RobotStyle.Ask, true)]
    [InlineData(RobotStyle.Tell, true)]
    [InlineData(RobotStyle.ColourOnly, false)]
    public void CheckSoonIsABubbleOnlyWithNoSoundAndNoRed(RobotStyle style, bool bubble)
    {
        var notice = RobotNotices.For(Alert(AgentLevel.SomeFreedom), style, sound: true, hasFix: true)!;

        (notice.ShowBubble, notice.TurnRed, notice.PlaySound).ShouldBe((bubble, false, false));
    }

    [Fact]
    public void GoodToKnowIsForHistoryOnly()
    {
        RobotNotices.For(Alert(AgentLevel.AsksFirst), RobotStyle.Ask, true, true).ShouldBeNull();
    }

    [Theory]
    [InlineData(true, AgentLevel.FullControl, 1)]
    [InlineData(false, AgentLevel.FullControl, 0)]
    [InlineData(true, AgentLevel.SomeFreedom, 0)]
    public void TheSoundPlaysOnlyForRedAndOnlyWhenChosen(bool sound, AgentLevel level, int plays)
    {
        var (watch, surface, played, robot) = Robot();
        watch.RobotSound = sound;
        var alert = Alert(level);

        robot.Notify(alert, Shown(watch, alert));

        played().ShouldBe(plays);
    }

    [Fact]
    public async Task NoUndoItOnlyOpensThePreview()
    {
        var (watch, surface, _, robot) = Robot();
        var alert = Alert(AgentLevel.FullControl);
        var fix = new Recorder();
        var details = new Recorder();
        var mute = new Recorder();
        var keep = new Recorder();
        var shown = watch.Add(alert, details, fix, "Remove");

        robot.Notify(alert, shown);
        surface.Notice!.Buttons.Select(b => b.Answer).ShouldContain(RobotAnswer.Undo);
        await robot.AnswerAsync(RobotAnswer.Undo, shown);

        fix.Runs.ShouldBe(1, "the fix's preview opens; it asks again before anything changes");
        (details.Runs, keep.Runs, mute.Runs).ShouldBe((0, 0, 0));
        surface.Hidden.ShouldBeTrue();
        watch.Answered.ShouldBeEmpty("an undo is logged only if it is made, in its preview");
        watch.HasSeriousAlert.ShouldBeFalse("answered: the robot calms");
    }

    [Fact]
    public async Task IgnoreUsesTheDontTellMeAgainList()
    {
        var (watch, _, _, robot) = Robot();
        var alert = Alert(AgentLevel.FullControl);
        var shown = Shown(watch, alert);

        await robot.AnswerAsync(RobotAnswer.Ignore, shown);
        await Task.Delay(50);

        watch.Muted.ShouldHaveSingleItem().Key.ShouldBe("agent|ClaudeCode");
        WatchAlert.For(alert.Rises, watch.Choices, T0).ShouldBeNull("not mentioned again");
    }

    [Fact]
    public async Task GotItAndKeepAreLoggedInHistory()
    {
        var (watch, _, _, robot) = Robot();
        var first = Alert(AgentLevel.FullControl, "Claude Code changed its permissions");
        var second = Alert(AgentLevel.FullControl, "Cursor changed its permissions");

        await robot.AnswerAsync(RobotAnswer.GotIt, Shown(watch, first));
        await robot.AnswerAsync(RobotAnswer.Keep, Shown(watch, second));

        watch.Answered.Select(a => a.What).ShouldBe(["Kept: Cursor changed its permissions", "Got it: Claude Code changed its permissions"]);
        var again = new WatchViewModel(new WatchSettingsStore(Path.Combine(_tree.Root, "w.json"), _tree.Reader()), new Clock(T0));
        again.Answered.Count.ShouldBe(2, "History survives a restart");
    }

    [Fact]
    public async Task KeepThatIsNotConfirmedIsNotLogged()
    {
        var watch = new WatchViewModel(new WatchSettingsStore(Path.Combine(_tree.Root, "w.json"), _tree.Reader()), new Clock(T0), check: new No()) { On = true };
        var robot = new RobotAlerts(watch, new Surface(), () => { });

        await robot.AnswerAsync(RobotAnswer.Keep, Shown(watch, Alert(AgentLevel.FullControl)));

        watch.Answered.ShouldBeEmpty();
        watch.Alerts.ShouldHaveSingleItem("not confirmed: nothing kept");
    }

    [Fact]
    public void TheStyleAndSoundSurviveARestart()
    {
        var path = Path.Combine(_tree.Root, "w.json");
        var watch = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader()), new Clock(T0));
        (watch.RobotAsk, watch.RobotSound).ShouldBe((true, true), "ask me, with sound, by default");

        watch.RobotColourOnly = true;
        watch.RobotSound = false;

        var again = new WatchViewModel(new WatchSettingsStore(path, _tree.Reader()), new Clock(T0));
        (again.RobotStyle, again.RobotColourOnly, again.RobotAsk, again.RobotSound).ShouldBe((RobotStyle.ColourOnly, true, false, false));
    }

    [Fact]
    public void ASeriousAlertTurnsTheRobotRedUntilAnswered()
    {
        var vm = new MainViewModel(new TreeScan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), new Clock(T0));
        vm.Watch.On = true;
        var shown = vm.Watch.Add(Alert(AgentLevel.FullControl), new Recorder(), null, string.Empty);
        vm.RobotMood.ShouldBe(RobotMood.Alert);

        vm.Watch.Acknowledge(shown);
        vm.RobotMood.ShouldBe(RobotMood.Calm);

        vm.Watch.Add(Alert(AgentLevel.SomeFreedom, "Cursor can edit files outside its project"), new Recorder(), null, string.Empty);
        vm.RobotMood.ShouldBe(RobotMood.Calm, "check soon never turns it red");
    }

    private (WatchViewModel Watch, Surface Surface, Func<int> Played, RobotAlerts Robot) Robot()
    {
        var watch = new WatchViewModel(new WatchSettingsStore(Path.Combine(_tree.Root, "w.json"), _tree.Reader()), new Clock(T0)) { On = true };
        var surface = new Surface();
        var plays = 0;
        return (watch, surface, () => plays, new RobotAlerts(watch, surface, () => plays++));
    }

    private static WatchAlertViewModel Shown(WatchViewModel watch, WatchAlert alert) => watch.Add(alert, new Recorder(), new Recorder(), "Remove");

    private sealed class Surface : IRobotSurface
    {
        public RobotNotice? Notice { get; private set; }

        public bool Hidden { get; private set; }

        public void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered) => Notice = notice;

        public void HideNotice() => Hidden = true;
    }

    private sealed class Recorder : ICommand
    {
        public event EventHandler? CanExecuteChanged
        {
            add { }
            remove { }
        }

        public int Runs { get; private set; }

        public bool CanExecute(object? parameter) => true;

        public void Execute(object? parameter) => Runs++;
    }

    private sealed class No : IUserCheck
    {
        public Task<CheckOutcome> ConfirmAsync(string reason) => Task.FromResult(CheckOutcome.NotConfirmed);

        public Task<string> StatusAsync() => Task.FromResult("No");
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class TreeScan(FixtureTree tree) : IScanService
    {
        public Core.IO.ScanEnvironment Environment => tree.Environment;

        public Core.Agents.MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine(tree.Reader());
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
