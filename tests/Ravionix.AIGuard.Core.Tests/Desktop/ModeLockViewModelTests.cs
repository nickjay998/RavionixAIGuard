using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Ravionix.AIGuard.Protection;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F27d: the guided mode lock on the Protection page. AI Guard shows the text and the steps and never writes the
/// file; Check again reads only. Where a registry policy is on the PC it shows only the two settings and says to ask
/// the IT administrator. Watching the lock is on at once; turning it off asks Windows Hello, and a "no" keeps it.
/// </summary>
public sealed class ModeLockViewModelTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly Check _check = new();
    private readonly Clipboard _clipboard = new();

    public void Dispose() => _tree.Dispose();

    private string OwnFile => ModeLock.FilePath(_tree.Environment.ProgramFiles);

    private async Task<MainViewModel> ModelAsync()
    {
        var watch = new WatchViewModel(new MemoryWatchSettings(), TimeProvider.System, check: _check);
        var vm = new MainViewModel(new Scanner(_tree), _clipboard, new Nop(), new Nop(), new Nop(), TimeProvider.System, watch: watch);
        await vm.ScanAsync();
        return vm;
    }

    [Fact]
    public async Task WithNoPolicyItShowsTheFileAndTheStepsAndWritesNothing()
    {
        var vm = await ModelAsync();
        var lockVm = vm.ModeLock;

        lockVm.State.ShouldBe(ModeLockState.NotSet);
        lockVm.StateText.ShouldStartWith("Off. A Claude Code session can still be switched");
        lockVm.Text.ShouldBe(ModeLock.Json);
        lockVm.HasSteps.ShouldBeTrue();
        lockVm.Steps.Count.ShouldBe(6);
        lockVm.Steps[3].ShouldContain(lockVm.Folder);
        lockVm.Steps[4].ShouldContain("won't start");
        lockVm.ShowWatch.ShouldBeFalse();

        lockVm.ShowStepsCommand.Execute(null);
        lockVm.ShowSteps.ShouldBeTrue();
        lockVm.CopyCommand.Execute(null);
        _clipboard.Text.ShouldBe(ModeLock.Json);

        await lockVm.CheckAsync();
        vm.Status.ShouldBe("The mode lock isn't in force yet.");
        Directory.Exists(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode")).ShouldBeFalse("AI Guard never writes the lock itself");
    }

    [Fact]
    public async Task OnceSavedCheckAgainSeesItAndWatchingItIsOnAtOnceButOffOnlyWithHello()
    {
        var vm = await ModelAsync();
        var lockVm = vm.ModeLock;
        var changes = new List<bool>();
        lockVm.WatchChanged += (_, w) => changes.Add(w);

        _tree.Write(OwnFile, ModeLock.Json);
        await lockVm.CheckAsync();

        vm.Status.ShouldBe("The mode lock is in force.");
        lockVm.IsOn.ShouldBeTrue();
        lockVm.StateText.ShouldEndWith("It comes from the file you saved.");
        lockVm.ShowText.ShouldBeFalse();
        lockVm.Steps.Count.ShouldBe(3, "the undo steps");
        lockVm.Steps[1].ShouldStartWith("2. Delete aiguard-mode-lock.json");
        lockVm.ShowWatch.ShouldBeTrue();

        lockVm.Watched = true;
        _check.Reasons.ShouldBeEmpty("watching more never asks");
        vm.Watch.ModeLockWatched.ShouldBeTrue();
        lockVm.Steps[2].ShouldContain("Turn off Watch the lock first");

        _check.Answer = CheckOutcome.NotConfirmed;
        await lockVm.StopWatchingAsync();
        vm.Watch.ModeLockWatched.ShouldBeTrue();
        vm.Status.ShouldBe("Not confirmed, so AI Guard still watches the lock.");

        _check.Answer = CheckOutcome.Confirmed;
        await lockVm.StopWatchingAsync();
        vm.Watch.ModeLockWatched.ShouldBeFalse();
        _check.Reasons.ShouldAllBe(r => r.Contains("stop watching the Claude Code mode lock", StringComparison.Ordinal));
        changes.ShouldBe([true, false]);
    }

    [Fact]
    public void WatchTheLockIsSavedWithTheOtherWatchChoicesAndWatchesTheLockFolders()
    {
        var path = Path.Combine(_tree.Environment.LocalAppData, "RavionixAIGuard", WatchSettingsStore.FileName);
        new WatchSettingsStore(path, _tree.Reader(), new Signer(new FixedKey(), _tree.Reader())).Save(WatchSettings.Default with { ModeLockWatched = true });
        new WatchSettingsStore(path, _tree.Reader(), new Signer(new FixedKey(), _tree.Reader())).Load().ModeLockWatched.ShouldBeTrue();

        var lockFolder = ModeLock.Folder(_tree.Environment.ProgramFiles);
        Core.Watch.WatchTargets.From(_tree.ScanMachine(), _tree.Environment).Folders.ShouldNotContain(f => f.Path == lockFolder);
        _tree.Configure(e => e with { ModeLockWatched = true });
        var folders = Core.Watch.WatchTargets.From(_tree.ScanMachine(), _tree.Environment).Folders;
        folders.ShouldContain(f => f.Path == lockFolder && f.IsUserLevel);
        folders.ShouldContain(f => f.Path == Path.GetDirectoryName(lockFolder));
    }

    [Fact]
    public async Task ARegistryPolicyGetsOnlyTheTwoSettingsForTheItAdministrator()
    {
        _tree.Registry.Set(PolicyHive.LocalMachine, "{\"model\": \"opus\"}");
        var lockVm = (await ModelAsync()).ModeLock;

        lockVm.AskAdmin.ShouldBeTrue();
        lockVm.HasSteps.ShouldBeFalse("a file would be passed over");
        lockVm.Text.ShouldBe(ModeLock.Lines);
        lockVm.StateText.ShouldContain("Ask your IT administrator");
    }

    [Fact]
    public async Task WithOnlyAManagedFileTheStepsStayButAskingItComesFirst()
    {
        _tree.Write(Path.Combine(_tree.Environment.ProgramFiles, "ClaudeCode", "managed-settings.json"), "{\"model\": \"opus\"}");
        var lockVm = (await ModelAsync()).ModeLock;

        lockVm.HasSteps.ShouldBeTrue("on a home PC the owner may have made that file");
        lockVm.StateText.ShouldContain("If it's your organisation's, ask your IT administrator first.");
        lockVm.Steps[0].ShouldStartWith("Before you start: if this PC's Claude Code policy is your organisation's");
        lockVm.Steps[1].ShouldStartWith("1. Open Notepad");
    }

    [Fact]
    public async Task AFileClaudeCodeCantParseIsSaidToStopItStarting()
    {
        _tree.Write(OwnFile, "{ \"disableAutoMode\": ");
        var lockVm = (await ModelAsync()).ModeLock;

        lockVm.StateText.ShouldContain("Claude Code won't start at all");
        lockVm.StateText.ShouldEndWith("(the steps below show how).");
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

    private sealed class FixedKey : IIntegrityKey
    {
        private readonly byte[] _key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

        public byte[] Key() => _key;
    }

    private sealed class Clipboard : IClipboardService
    {
        public string? Text { get; private set; }

        public void SetText(string text) => Text = text;
    }

    private sealed class Nop : ISaveFileService, IReportFileWriter, IFileLocationOpener
    {
        public string? AskForHtmlPath(string suggestedFileName) => null;

        public void Write(string path, string text)
        {
        }

        public (bool Opened, string? Reason) TryOpen(string path) => (false, null);
    }
}
