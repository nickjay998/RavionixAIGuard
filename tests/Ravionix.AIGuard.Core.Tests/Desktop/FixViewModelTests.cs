using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6d "Fix this" in the window: the change is shown before anything happens, nothing is written unless
/// the user says yes, one fix per click, and every fix is listed for undo. Driven with the real fix
/// service against a fixture machine, never the real one.
/// </summary>
public sealed class FixViewModelTests : IDisposable
{
    private readonly FixtureTree _tree = new();
    private readonly FakeConfirm _confirm = new();

    public void Dispose() => _tree.Dispose();

    private string UserSettings => Path.Combine(_tree.ClaudeDir, "settings.json");

    private const string Bypass = "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\", \"allow\": [\"Bash\"]}\n}\n";

    private MainViewModel Model() => new(
        new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
        new SettingsFixService(_tree.Environment, TimeProvider.System), _confirm);

    [Fact]
    public async Task OnlyAnItemWithAOneClickFixCanBeFixedAndItShowsTheChangeFirst()
    {
        _tree.Write(UserSettings, Bypass);
        var vm = Model();
        await vm.ScanAsync();

        var bypass = vm.Items.Single(i => i.RuleId == "CC-MODE-BYPASS");
        bypass.HasFixInfo.ShouldBeTrue();
        bypass.FixText.ShouldContain("Now:   \"bypassPermissions\"");
        bypass.FixText.ShouldContain("After: \"default\"");

        vm.SelectedItem = bypass;
        vm.FixCommand.CanExecute(null).ShouldBeTrue();

        vm.SelectedItem = vm.Items.First(i => !i.HasFixInfo);
        vm.FixCommand.CanExecute(null).ShouldBeFalse();
    }

    [Fact]
    public async Task SayingNoChangesNothing()
    {
        _tree.Write(UserSettings, Bypass);
        var vm = Model();
        await vm.ScanAsync();
        vm.SelectedItem = vm.Items.Single(i => i.HasOneClickFix);
        _confirm.Answer = false;

        vm.FixCommand.Execute(null);

        _confirm.Asked.ShouldHaveSingleItem().ShouldContain("Make this change?");
        File.ReadAllText(UserSettings).ShouldBe(Bypass);
        vm.Status.ShouldBe("Nothing was changed.");
        vm.Fixes.ShouldBeEmpty();
    }

    [Fact]
    public async Task SayingYesMakesOneFixListsItAndUndoPutsItBack()
    {
        _tree.Write(UserSettings, Bypass);
        var vm = Model();
        await vm.ScanAsync();
        vm.SelectedItem = vm.Items.Single(i => i.HasOneClickFix);

        vm.FixCommand.Execute(null);

        File.ReadAllText(UserSettings).ShouldBe(Bypass.Replace("bypassPermissions", "default", StringComparison.Ordinal));
        vm.Status.ShouldStartWith("Done:");
        vm.FixCommand.CanExecute(null).ShouldBeFalse("one fix per item until the next scan");
        var listed = vm.Fixes.ShouldHaveSingleItem();
        listed.Detail.ShouldContain("permissions.defaultMode");
        vm.SelectedFix.ShouldBe(listed);

        vm.UndoCommand.Execute(null);

        _confirm.Asked.Count.ShouldBe(2);
        _confirm.Asked[1].ShouldContain("Undo this change?");
        File.ReadAllText(UserSettings).ShouldBe(Bypass);
        vm.Status.ShouldStartWith("Undone:");
        vm.Fixes.ShouldBeEmpty();
        vm.UndoCommand.CanExecute(null).ShouldBeFalse();
    }

    [Fact]
    public async Task TheUndoListSurvivesARestartOfTheApp()
    {
        _tree.Write(UserSettings, Bypass);
        var first = Model();
        await first.ScanAsync();
        first.SelectedItem = first.Items.Single(i => i.HasOneClickFix);
        first.FixCommand.Execute(null);

        var second = Model();

        second.Fixes.ShouldHaveSingleItem();
        second.UndoCommand.CanExecute(null).ShouldBeTrue();
    }

    [Fact]
    public async Task HardeningShowsEveryLineFirstAndIsListedForUndo()
    {
        _tree.Write(UserSettings, Bypass);
        var vm = Model();
        vm.HardenCommand.CanExecute(null).ShouldBeFalse("it needs a scan first");
        await vm.ScanAsync();
        vm.BlockSkillShell = true;

        vm.HardenCommand.Execute(null);

        _confirm.Asked.ShouldHaveSingleItem().ShouldContain("Read(~/.ssh/**)");
        _confirm.Asked[0].ShouldContain("disableSkillShellExecution");
        _confirm.Asked[0].ShouldContain("Add these lines?");
        File.ReadAllText(UserSettings).ShouldContain("\"disableBypassPermissionsMode\": \"disable\"");
        vm.Fixes.ShouldHaveSingleItem().Title.ShouldContain("Harden");

        vm.UndoCommand.Execute(null);
        File.ReadAllText(UserSettings).ShouldBe(Bypass);
    }

    [Fact]
    public void FixesAlwaysComeWithAConfirmation()
    {
        Should.Throw<ArgumentException>(() => new MainViewModel(
            new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
            new SettingsFixService(_tree.Environment, TimeProvider.System), confirm: null));
    }

    private sealed class FakeConfirm : IConfirmService
    {
        public bool Answer { get; set; } = true;

        public List<string> Asked { get; } = [];

        public bool Confirm(string title, string message)
        {
            Asked.Add(message);
            return Answer;
        }
    }

    private sealed class Scan(FixtureTree tree) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        MachineScanResult IScanService.Scan(CancellationToken cancellationToken) => tree.ScanMachine();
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
        public void Write(string path, string text) => throw new InvalidOperationException("not used");
    }

    private sealed class NoOpener : IFileLocationOpener
    {
        public (bool Opened, string? Reason) TryOpen(string path) => (false, "not used");
    }
}
