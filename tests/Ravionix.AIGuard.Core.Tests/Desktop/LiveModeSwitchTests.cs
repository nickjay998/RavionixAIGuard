using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F27b: turning Live mode watch on and off from the Protection page. On: the exact lines first, then Windows Hello,
/// then it is in the list of fixes; the setting is saved only once the hook is in the file. Off and Undo make AI Guard
/// less watchful, so they ask Windows Hello first; a "no" changes nothing.
/// </summary>
public sealed class LiveModeSwitchTests : IDisposable
{
    private const string Command = "\"C:\\Program Files\\AI Guard\\aiguard-hook.exe\"";

    private readonly FixtureTree _tree = new();
    private readonly Check _check = new();
    private readonly Asker _confirm = new();
    private readonly List<bool> _changes = [];

    public LiveModeSwitchTests()
    {
        _tree.Configure(e => e with { OwnHookCommand = Command });
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{}");
    }

    public void Dispose() => _tree.Dispose();

    private string Settings => File.ReadAllText(Path.Combine(_tree.ClaudeDir, "settings.json"));

    private async Task<MainViewModel> ModelAsync()
    {
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System, check: _check);
        var vm = new MainViewModel(new Scanner(_tree), new Nop(), new Nop(), new Nop(), new Nop(), TimeProvider.System,
            new SettingsFixService(_tree.Environment, TimeProvider.System), _confirm, watch);
        vm.LiveModeChanged += (_, on) => _changes.Add(on);
        await vm.ScanAsync();
        return vm;
    }

    [Fact]
    public async Task TurningItOnShowsTheLinesThenAsksItsYouThenAddsTheHook()
    {
        var vm = await ModelAsync();

        await vm.TurnOnLiveModeAsync();

        _confirm.Shown.ShouldHaveSingleItem().ShouldContain("Adds:");
        _check.Reasons.ShouldHaveSingleItem().ShouldContain("Live mode watch hook");
        Settings.ShouldContain("aiguard-hook.exe");
        vm.LiveModeIsOn.ShouldBeTrue();
        vm.Watch.LiveMode.ShouldBe(LiveModeWatch.TellMe);
        _changes.ShouldBe([true]);
        vm.Fixes.ShouldHaveSingleItem().Title.ShouldBe("Turn on Live mode watch for Claude Code");
    }

    [Fact]
    public async Task ANoAtEitherStepChangesNothing()
    {
        var vm = await ModelAsync();
        _confirm.Answer = false;
        await vm.TurnOnLiveModeAsync();
        _confirm.Answer = true;
        _check.Answer = CheckOutcome.NotConfirmed;
        await vm.TurnOnLiveModeAsync();

        Settings.ShouldBe("{}");
        vm.LiveModeIsOn.ShouldBeFalse();
        _changes.ShouldBeEmpty();
    }

    [Fact]
    public async Task TurningItOffAsksItsYouFirstAndThenRemovesOnlyItsHook()
    {
        var vm = await ModelAsync();
        await vm.TurnOnLiveModeAsync();
        await vm.ScanAsync();

        _check.Answer = CheckOutcome.NotConfirmed;
        await vm.TurnOffLiveModeAsync();
        vm.LiveModeIsOn.ShouldBeTrue("not confirmed: it stays on");
        Settings.ShouldContain("aiguard-hook.exe");

        _check.Answer = CheckOutcome.Confirmed;
        await vm.TurnOffLiveModeAsync();
        _check.Reasons.ShouldContain("Confirm it's you to turn off Live mode watch");
        vm.LiveModeIsOn.ShouldBeFalse();
        Settings.ShouldNotContain("aiguard-hook.exe");
        _changes.ShouldBe([true, false]);
    }

    [Fact]
    public async Task UndoingTheHookAsksItsYouAndTurnsLiveModeWatchOff()
    {
        var vm = await ModelAsync();
        await vm.TurnOnLiveModeAsync();
        vm.SelectedFix = vm.Fixes.Single();

        vm.UndoCommand.Execute(null);
        for (var i = 0; i < 100 && vm.LiveModeIsOn; i++)
        {
            await Task.Delay(20);
        }

        _check.Reasons.ShouldContain(r => r.StartsWith("Confirm it's you to undo", StringComparison.Ordinal));
        vm.LiveModeIsOn.ShouldBeFalse();
        Settings.ShouldBe("{}");
        _changes.ShouldBe([true, false]);
    }

    private sealed class Scanner(FixtureTree tree) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        public MachineScanResult Scan(CancellationToken cancellationToken) => tree.ScanMachine();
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
        public bool Answer { get; set; } = true;

        public List<string> Shown { get; } = [];

        public bool Confirm(string title, string message)
        {
            Shown.Add(message);
            return Answer;
        }

        public bool ConfirmFix(FixPreviewViewModel preview) => Answer;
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
