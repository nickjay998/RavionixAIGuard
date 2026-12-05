extern alias hook;

using System.IO.Pipes;
using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Ravionix.AIGuard.Fix;
using Shouldly;
using HookProgram = hook::Ravionix.AIGuard.Hook.Program;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F27c: "Ask me first". For a PreToolUse in auto or bypass mode the app answers one byte, and the helper then prints
/// its own fixed "ask" answer: the only thing it can ever print. A program posing as AI Guard can't make it print allow,
/// deny or any text of its own. Also: "Ask me first in this session" from the robot, back to "Tell me" only after
/// Windows Hello, an honest state line, and re-pointing a hook that runs another copy's helper.
/// </summary>
[Collection(LiveModePipesRunAlone.Name)]
public sealed class LiveModeAskTests : IDisposable
{
    private const string Command = "\"C:\\Program Files\\AI Guard\\aiguard-hook.exe\"";
    private const string Session = "s-1";

    private readonly FixtureTree _tree = new();

    public LiveModeAskTests()
    {
        _tree.Configure(e => e with { OwnHookCommand = Command });
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{}");
    }

    public void Dispose() => _tree.Dispose();

    private static MemoryStream Stdin(string hookEvent, string mode) => new(Encoding.UTF8.GetBytes(
        $"{{\"session_id\":\"{Session}\",\"cwd\":\"C:/w\",\"permission_mode\":\"{mode}\",\"hook_event_name\":\"{hookEvent}\",\"tool_name\":\"Bash\",\"tool_input\":{{\"command\":\"rm -rf x\"}}}}"));

    private static string PipeName() => "RavionixAIGuard.LiveMode.Test." + Guid.NewGuid().ToString("N");

    private static async Task<string> HelperSaysAsync(string pipe, string hookEvent, string mode)
    {
        var stdout = new MemoryStream();
        try
        {
            await HookProgram.RunAsync(Stdin(hookEvent, mode), stdout, null, pipe);
        }
        catch (OperationCanceledException)
        {
            // No answer in time: Main catches this; nothing was printed.
        }

        return Encoding.UTF8.GetString(stdout.ToArray());
    }

    [Theory]
    [InlineData(new byte[] { 0x01 }, true)]
    [InlineData(new byte[] { 0x01, (byte)'d', (byte)'e', (byte)'n', (byte)'y' }, true)]
    [InlineData(new byte[] { 0x00 }, false)]
    [InlineData(new byte[] { 0x02 }, false)]
    [InlineData(new byte[] { (byte)'a', (byte)'l', (byte)'l', (byte)'o', (byte)'w' }, false)]
    [InlineData(new byte[] { (byte)'{', (byte)'"', (byte)'d' }, false)]
    [InlineData(new byte[0], false)]
    public async Task APretendAiGuardCanAtMostMakeClaudeAskNeverAllowOrDenyOrPrintItsOwnText(byte[] reply, bool asks)
    {
        var name = PipeName();
        await using var squatter = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var serve = Task.Run(async () =>
        {
            await squatter.WaitForConnectionAsync();
            var header = new byte[1026];
            _ = await squatter.ReadAsync(header);
            try
            {
                if (reply.Length > 0)
                {
                    await squatter.WriteAsync(reply);
                    await squatter.FlushAsync();
                }
            }
            catch (IOException)
            {
                // The helper took the first byte and left; the rest of a long reply has nowhere to go.
            }

            try
            {
                squatter.Disconnect();
            }
            catch (IOException)
            {
                // Already gone.
            }
        });

        var said = await HelperSaysAsync(name, "PreToolUse", "default");
        await serve;

        said.ShouldBe(asks ? LiveModeProtocol.AskJson : string.Empty);
        said.ShouldNotContain("allow");
        said.ShouldNotContain("\"deny\"");
    }

    [Fact]
    public async Task WithAskMeFirstOnlyAPreToolUseInAutoOrBypassGetsAsk()
    {
        var name = PipeName();
        var policy = new LiveModeAskPolicy { AskFirst = true };
        using var server = new LiveModeServer(policy.ShouldAsk);
        server.Start(name, out _).ShouldBeTrue();

        (await HelperSaysAsync(name, "PreToolUse", "auto")).ShouldBe(LiveModeProtocol.AskJson);
        (await HelperSaysAsync(name, "PreToolUse", "bypassPermissions")).ShouldBe(LiveModeProtocol.AskJson);
        (await HelperSaysAsync(name, "PreToolUse", "default")).ShouldBeEmpty();
        (await HelperSaysAsync(name, "PreToolUse", "acceptEdits")).ShouldBeEmpty();
        (await HelperSaysAsync(name, "UserPromptSubmit", "auto")).ShouldBeEmpty("only a tool use can be asked about");

        policy.AskFirst = false;
        (await HelperSaysAsync(name, "PreToolUse", "auto")).ShouldBeEmpty("Tell me only");
        policy.AskInSession(LiveModeProtocol.HashSession(Session));
        (await HelperSaysAsync(name, "PreToolUse", "auto")).ShouldBe(LiveModeProtocol.AskJson, "asked first in this session");
        policy.AsksIn(LiveModeProtocol.HashSession("another")).ShouldBeFalse();
    }

    /// <summary>The real helper, against a pipe of AI Guard's real name that takes the message and never answers.</summary>
    [Fact]
    public async Task AnAppThatDoesntAnswerCostsAtMostTheShortWait()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "aiguard-hook.exe");
        NamedPipeServerStream silent;
        try
        {
            silent = new NamedPipeServerStream(LiveModeServer.Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance);
        }
        catch (IOException)
        {
            return; // A running AI Guard holds the real name; the in-process tests above cover the rest.
        }

        await using (silent)
        {
            var serve = silent.WaitForConnectionAsync();
            var clock = System.Diagnostics.Stopwatch.StartNew();
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false })!;
            await p.StandardInput.BaseStream.WriteAsync(Stdin("PreToolUse", "auto").ToArray());
            p.StandardInput.Close();
            var output = await p.StandardOutput.ReadToEndAsync();
            await p.WaitForExitAsync();

            clock.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(3), "about the 0.4 s wait, plus start-up");
            p.ExitCode.ShouldBe(0);
            output.ShouldBeEmpty("no answer, no ask");
            await serve;
        }
    }

    [Fact]
    public void WithTellMeTheRobotOffersAskMeFirstInThisSessionAndGivesThatSessionToThePolicy()
    {
        var settings = new MemoryWatchSettings();
        settings.Save(WatchSettings.Default with { LiveMode = LiveModeWatch.TellMe });
        var watch = new WatchViewModel(settings, TimeProvider.System);
        var alert = new LiveModeTracker().Observe(new LiveModeMessage("PreToolUse", "auto", new string('E', 16), null, "Bash"), DateTimeOffset.UnixEpoch)!.Alert!;
        var shown = watch.Add(alert, new RelayCommand(() => { }, () => true), null, string.Empty);
        var surface = new Surface();
        var asked = new List<string>();

        new RobotAlerts(watch, surface, () => { }, asked.Add).Notify(alert, shown);
        surface.Shown!.Buttons.Select(b => b.Label).ShouldBe(["Got it", "Ask me first in this session"]);
        surface.Shown.StaysUntilAnswered.ShouldBeTrue();
        surface.Answer!(RobotAnswer.AskFirstHere);

        asked.ShouldBe([new string('E', 16)]);
        watch.Answered.ShouldContain(a => a.Text.Contains("Ask me first in this session", StringComparison.Ordinal));
        RobotNotices.ForLiveMode(alert, sound: false).Buttons.Select(b => b.Label).ShouldBe(["Got it"], "with Ask me first, every such session already asks");
    }

    [Fact]
    public async Task AskMeFirstNeedsNoHelloButGoingBackToTellMeDoes()
    {
        var check = new Check();
        var vm = await ModelAsync(check);
        await vm.TurnOnLiveModeAsync();
        check.Reasons.Clear();

        vm.LiveModeAskFirst = true;
        vm.Watch.LiveMode.ShouldBe(LiveModeWatch.AskFirst);
        check.Reasons.ShouldBeEmpty("asking first covers more");

        check.Answer = CheckOutcome.NotConfirmed;
        await vm.StopAskingFirstAsync();
        vm.Watch.LiveMode.ShouldBe(LiveModeWatch.AskFirst, "not confirmed: it keeps asking");

        check.Answer = CheckOutcome.Confirmed;
        await vm.StopAskingFirstAsync();
        vm.Watch.LiveMode.ShouldBe(LiveModeWatch.TellMe);
        check.Reasons.ShouldAllBe(r => r.Contains("stop Claude Code asking first", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheStateLineSaysWhenItIsntReallyWatching()
    {
        var vm = await ModelAsync(new Check());
        vm.LiveModeText.ShouldStartWith("Off.");

        await vm.TurnOnLiveModeAsync();
        await vm.ScanAsync();
        vm.LiveModeText.ShouldStartWith("On, but AI Guard isn't listening", Case.Sensitive, "the app hasn't opened its pipe in this test");
        vm.LiveModeListening = true;
        vm.LiveModeText.ShouldStartWith("On. When a Claude Code session switches");

        // Off in AI Guard, but the hook is still in the settings (say, the settings file was restored from a backup).
        vm.Watch.SaveLiveMode(LiveModeWatch.Off);
        await vm.ScanAsync();
        vm.LiveModeText.ShouldStartWith("Off, but AI Guard's hook is still in your Claude Code settings");
        vm.ShowTurnOffLiveMode.ShouldBeTrue();
    }

    [Fact]
    public async Task AHookRunningAnotherCopysHelperIsRepointedToThisCopyAfterThePreviewAndHello()
    {
        // An older install's hooks, as F27b would have written them for a copy elsewhere.
        var old = "\"D:\\Old\\aiguard-hook.exe\"";
        var plan = FixPlanner.LiveModeOn(_tree.Scan().Model, old).Plan!;
        new SettingsFixWriter(_tree.Environment, FixJournal.ForUser(_tree.Environment, _tree.Reader()), TimeProvider.System).Apply(plan);
        var check = new Check();
        var confirm = new Asker();
        var vm = await ModelAsync(check, confirm);
        vm.Watch.SaveLiveMode(LiveModeWatch.TellMe);
        await vm.ScanAsync();
        vm.LiveModeStale.ShouldBeTrue();
        vm.ShowRepointLiveMode.ShouldBeTrue();

        await vm.RepointLiveModeAsync();

        confirm.Shown.ShouldHaveSingleItem().ShouldContain("Then:");
        check.Reasons.ShouldContain("Confirm it's you to point Live mode watch at this copy of AI Guard");
        var settings = File.ReadAllText(Path.Combine(_tree.ClaudeDir, "settings.json"));
        settings.ShouldNotContain("D:\\\\Old");
        settings.ShouldContain("Program Files");
        vm.LiveModeStale.ShouldBeFalse();
        vm.LiveModeHookPresent.ShouldBeTrue();
        vm.Fixes.Select(f => f.Title).ShouldContain("Point Live mode watch at this copy of AI Guard");
        vm.Fixes.Select(f => f.Title).Count(t => t == "Turn on Live mode watch for Claude Code").ShouldBe(2, "the old install's own record, and this copy's: each half has its own Undo");
    }

    private async Task<MainViewModel> ModelAsync(Check check, Asker? confirm = null)
    {
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System, check: check);
        var vm = new MainViewModel(new Scanner(_tree), new Nop(), new Nop(), new Nop(), new Nop(), TimeProvider.System,
            new SettingsFixService(_tree.Environment, TimeProvider.System), confirm ?? new Asker(), watch);
        await vm.ScanAsync();
        return vm;
    }

    private sealed class Scanner(FixtureTree tree) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();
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

    private sealed class Asker : IConfirmService
    {
        public List<string> Shown { get; } = [];

        public bool Confirm(string title, string message)
        {
            Shown.Add(message);
            return true;
        }

        public bool ConfirmFix(FixPreviewViewModel preview) => true;
    }

    private sealed class Nop : IClipboardService, ISaveFileService, IReportFileWriter, IFileLocationOpener
    {
        public void SetText(string text)
        {
        }

        public string? AskForHtmlPath(string suggestedFileName) => null;

        public void Write(string path, string text)
        {
        }

        public (bool Opened, string? Reason) TryOpen(string path) => (false, null);
    }
}
