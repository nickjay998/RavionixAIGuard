extern alias hook;

using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Shouldly;
using HookInput = hook::Ravionix.AIGuard.Hook.HookInput;
using HookProgram = hook::Ravionix.AIGuard.Hook.Program;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F27a: Live mode watch, "Tell me". The hook helper passes on only the event, the mode, a hash of the session, the
/// folder and the tool name: never the prompt, the transcript path, a tool's input or its output (canaries). It writes
/// nothing to stdout, always exits 0, and exits at once when AI Guard isn't listening. The app's pipe takes one capped
/// message per connection, and one alert per session per change into auto or bypass.
/// </summary>
/// <summary>
/// F27c: the tests that talk over real pipes run on their own, after the parallel tests. The helper gives AI Guard 400 ms
/// to read and answer; a test host whose thread pool is busy with other tests' work can't promise that.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class LiveModePipesRunAlone
{
    public const string Name = "Live mode pipes, alone";
}

[Collection(LiveModePipesRunAlone.Name)]
public sealed class LiveModeTests
{
    private const string Canary = "CANARY-F27-NEVER-LEAVES";

    private static string Input(string hookEvent, string mode, string? before = null) =>
        "{\"session_id\":\"s-" + Canary + "-id\","
        + "\"transcript_path\":\"C:/Users/me/.claude/projects/p/" + Canary + ".jsonl\","
        + (before ?? string.Empty)
        + "\"prompt\":\"" + Canary + " please\","
        + "\"tool_input\":{\"command\":\"echo " + Canary + "\",\"nested\":[{\"x\":\"" + Canary + "\"}]},"
        + "\"tool_response\":{\"stdout\":\"" + new string('y', 100_000) + Canary + "\"},"
        + "\"cwd\":\"C:/Users/me/code/shop\",\"permission_mode\":\"" + mode + "\",\"hook_event_name\":\"" + hookEvent + "\",\"tool_name\":\"Bash\"}";

    private static MemoryStream Stdin(string json) => new(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void TheHelperKeepsOnlyTheFiveAllowedFieldsAndNeverDecodesTheRest()
    {
        var fields = HookInput.Read(Stdin(Input("PreToolUse", "auto"))).ShouldNotBeNull();

        fields.Keys.ShouldBe(["session_id", "cwd", "permission_mode", "hook_event_name", "tool_name"], ignoreOrder: true);
        fields.Where(f => f.Key != "session_id").ShouldAllBe(f => !f.Value.Contains(Canary, StringComparison.Ordinal));
        fields["permission_mode"].ShouldBe("auto");
    }

    [Theory]
    [InlineData(@"C:\Users\me\code\shop", @"C:\Users\me", @"%USERPROFILE%\code\shop")]
    [InlineData("C:/Users/me/code/shop", @"C:\Users\me", "%USERPROFILE%/code/shop")]
    [InlineData(@"c:\users\ME", @"C:\Users\me\", "%USERPROFILE%")]
    [InlineData(@"C:\Users\meg\code", @"C:\Users\me", @"C:\Users\meg\code")]
    [InlineData(@"D:\work", @"C:\Users\me", @"D:\work")]
    public void TheUsersFolderIsFoldedWhicheverSlashClaudeCodeUses(string folder, string profile, string expected) =>
        LiveModeProtocol.FoldProfile(folder, profile).ShouldBe(expected);

    [Fact]
    public void AByteOrderMarkSomeShellsAddIsSkipped()
    {
        var input = new MemoryStream([0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(Input("PreToolUse", "auto"))]);

        HookInput.Read(input).ShouldNotBeNull()["permission_mode"].ShouldBe("auto");
    }

    [Fact]
    public void BadInputGivesNothing()
    {
        HookInput.Read(Stdin("not json")).ShouldBeNull();
        HookInput.Read(Stdin("{\"permission_mode\":\"auto\"}")).ShouldBeNull("no event name");
        HookInput.Read(Stdin("{\"hook_event_name\":{\"a\":1},\"permission_mode\":\"auto\"}")).ShouldBeNull("the event must be a string");
        HookInput.Read(Stdin(string.Empty)).ShouldBeNull();
    }

    [Fact]
    public async Task OnlyTheHashedSessionTheFoldedFolderTheModeTheEventAndTheToolReachTheApp()
    {
        var name = "RavionixAIGuard.LiveMode.Test." + Guid.NewGuid().ToString("N");
        var got = new TaskCompletionSource<LiveModeMessage>();
        using var server = new LiveModeServer(m => !got.TrySetResult(m));
        server.Start(name, out var problem).ShouldBeTrue(problem);

        await HookProgram.RunAsync(Stdin(Input("UserPromptSubmit", "bypassPermissions")), Stream.Null, @"C:\Users\me", name);
        var message = await got.Task.WaitAsync(TimeSpan.FromSeconds(10));

        message.ShouldBe(new LiveModeMessage("UserPromptSubmit", "bypassPermissions", LiveModeProtocol.HashSession("s-" + Canary + "-id"), "%USERPROFILE%/code/shop", "Bash"));
        Encoding.UTF8.GetString(LiveModeProtocol.Write(message)).ShouldNotContain(Canary);
    }

    [Fact]
    public async Task WithAiGuardNotListeningTheHelperReturnsAtOnceWithoutReadingStdin()
    {
        var stdin = new Untouchable();
        var stdout = new MemoryStream();
        var clock = Stopwatch.StartNew();

        await HookProgram.RunAsync(stdin, stdout, null, "RavionixAIGuard.LiveMode.Nobody." + Guid.NewGuid().ToString("N"));

        stdout.Length.ShouldBe(0);

        stdin.Touched.ShouldBeFalse();
        clock.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(1), "no retry or wait when the pipe isn't there");
    }

    [Fact]
    public async Task TheRealHelperWritesNothingAndExitsZeroWhetherOrNotAiGuardListens()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "aiguard-hook.exe");
        File.Exists(exe).ShouldBeTrue(exe);
        var got = new TaskCompletionSource<LiveModeMessage>();

        async Task<(int Exit, string Out, string Err)> RunAsync()
        {
            using var p = Process.Start(new ProcessStartInfo(exe) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false })!;
            try
            {
                await p.StandardInput.BaseStream.WriteAsync(Encoding.UTF8.GetBytes(Input("PreToolUse", "auto")));
                p.StandardInput.Close();
            }
            catch (IOException)
            {
                // Not listening: the helper left without reading stdin, as it should.
            }

            var output = await p.StandardOutput.ReadToEndAsync();
            var error = await p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            return (p.ExitCode, output, error);
        }

        (await RunAsync()).ShouldBe((0, string.Empty, string.Empty));

        using (var server = new LiveModeServer(m =>
        {
            got.TrySetResult(m);
            return false;
        }))
        {
            if (server.Start(out _))
            {
                (await RunAsync()).ShouldBe((0, string.Empty, string.Empty));
                (await got.Task.WaitAsync(TimeSpan.FromSeconds(10))).Mode.ShouldBe("auto");
            }
        }
    }

    [Fact]
    public async Task TheAppTakesOneCappedMessagePerConnectionAndDropsTheRestSilently()
    {
        var name = "RavionixAIGuard.LiveMode.Test." + Guid.NewGuid().ToString("N");
        var received = new List<LiveModeMessage>();
        using var server = new LiveModeServer(m =>
        {
            lock (received)
            {
                received.Add(m);
            }

            return false;
        });
        server.Start(name, out _).ShouldBeTrue();

        async Task SendAsync(byte[] bytes)
        {
            await using var client = new NamedPipeClientStream(".", name, PipeDirection.Out, PipeOptions.CurrentUserOnly);
            await client.ConnectAsync(5000);
            try
            {
                await client.WriteAsync(bytes);
            }
            catch (IOException)
            {
                // Too long: the app stopped reading and hung up, as it should.
            }
        }

        var tooLong = new byte[LiveModeProtocol.MaxMessageBytes + 502];
        tooLong[0] = (byte)((LiveModeProtocol.MaxMessageBytes + 500) & 0xFF);
        tooLong[1] = (byte)((LiveModeProtocol.MaxMessageBytes + 500) >> 8);
        await SendAsync(tooLong);
        await SendAsync("{\"v\":1,\"e\":\"PreToolUse\"}"u8.ToArray()); // not framed: its first two bytes read as a length far over the cap
        await SendAsync(LiveModeProtocol.Frame("{\"v\":2,\"e\":\"PreToolUse\"}"u8.ToArray()));
        await SendAsync(LiveModeProtocol.Frame("{\"v\":1,\"e\":\"PreToolUse\",\"x\":\"extra\"}"u8.ToArray()));
        await SendAsync(LiveModeProtocol.Frame(LiveModeProtocol.Write(new LiveModeMessage("PreToolUse", "auto", "0123456789ABCDEF", "C:/p", "Bash"))));

        for (var i = 0; i < 100 && received.Count == 0; i++)
        {
            await Task.Delay(50);
        }

        await Task.Delay(200);
        received.ShouldHaveSingleItem().Mode.ShouldBe("auto");
    }

    [Fact]
    public void IfAnotherProgramHoldsThePipeNameLiveModeWatchSaysItCantStart()
    {
        var name = "RavionixAIGuard.LiveMode.Test." + Guid.NewGuid().ToString("N");
        using var squatter = new NamedPipeServerStream(name, PipeDirection.In, 1);
        using var server = new LiveModeServer(_ => false);

        server.Start(name, out var problem).ShouldBeFalse();

        problem.ShouldBe("Live mode watch can't start: another program is already using its connection on this PC.");
    }

    [Fact]
    public void OneAlertPerSessionPerChangeIntoAutoOrBypassAndGoingBackIsOnlyAHistoryLine()
    {
        var tracker = new LiveModeTracker();
        var a = new string('A', 16);
        var b = new string('B', 16);
        LiveModeChange? See(string session, string mode, string e = "PreToolUse") =>
            tracker.Observe(new LiveModeMessage(e, mode, session, "%USERPROFILE%/code/shop", "Bash"), DateTimeOffset.UnixEpoch);

        See(a, "default", "UserPromptSubmit").ShouldBeNull();
        var alert = See(a, "auto").ShouldNotBeNull().Alert.ShouldNotBeNull();
        alert.Main.RuleId.ShouldBe(LiveModeTracker.AutoRule);
        alert.Main.Level.ShouldBe(AgentLevel.ALotOfFreedom);
        alert.Why.ShouldContain("in %USERPROFILE%/code/shop");
        See(a, "auto").ShouldBeNull("not one per tool call");
        See(a, "auto", "PostToolUse").ShouldBeNull();

        See(a, "bypassPermissions").ShouldNotBeNull().Alert.ShouldNotBeNull().Main.Level.ShouldBe(AgentLevel.FullControl);
        var back = See(a, "plan").ShouldNotBeNull();
        back.Alert.ShouldBeNull();
        back.Cleared.ShouldBe("Claude Code asks first again in %USERPROFILE%/code/shop (plan mode)");
        See(a, "auto").ShouldNotBeNull().Alert.ShouldNotBeNull("a new change into auto alerts again");

        See(b, "bypassPermissions").ShouldNotBeNull().Alert.ShouldNotBeNull("another session is its own");
        tracker.ModeOf(b).ShouldBe("bypassPermissions");

        // Untrusted messages: unknown modes or events, and odd session ids, are ignored.
        See(b, "yolo").ShouldBeNull();
        See(new string('C', 16), "auto", "SomethingElse").ShouldBeNull();
        See("not-a-hash", "auto").ShouldBeNull();
        See(new string('c', 16), "auto").ShouldBeNull();
    }

    [Fact]
    public void FromTheRobotItIsARedAlertWithGotItWhateverTheRobotStyle()
    {
        var alert = new LiveModeTracker().Observe(new LiveModeMessage("PreToolUse", "auto", new string('D', 16), null, "Bash"), DateTimeOffset.UnixEpoch)!.Alert!;

        var notice = RobotNotices.ForLiveMode(alert, sound: true);
        notice.TurnRed.ShouldBeTrue();
        notice.PlaySound.ShouldBeTrue();
        notice.ShowBubble.ShouldBeTrue();
        notice.Buttons.Select(b => b.Label).ShouldBe(["Got it"], "Ask me first in this session comes with F27c");
        notice.Text.ShouldContain("in a session");

        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System);
        var surface = new Surface();
        var shown = watch.Add(alert, new RelayCommand(() => { }, () => true), null, string.Empty);
        var sounds = 0;
        new RobotAlerts(watch, surface, () => sounds++).Notify(alert, shown);
        surface.Shown.ShouldNotBeNull().Buttons.Select(b => b.Label).ShouldBe(["Got it"], "not the Ask style's Keep / Undo");
        sounds.ShouldBe(1);
        watch.HasSeriousAlert.ShouldBeTrue("a real risk alert");
    }

    private sealed class Surface : IRobotSurface
    {
        public RobotNotice? Shown { get; private set; }

        public void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered) => Shown = notice;

        public void HideNotice()
        {
        }
    }

    /// <summary>Stdin that records whether anything read it.</summary>
    private sealed class Untouchable : MemoryStream
    {
        public bool Touched { get; private set; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Touched = true;
            return 0;
        }

        public override int Read(Span<byte> buffer)
        {
            Touched = true;
            return 0;
        }
    }
}
