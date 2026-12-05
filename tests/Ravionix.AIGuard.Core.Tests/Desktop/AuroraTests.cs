using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F14 Aurora glass: the freedom meter's pin follows the level (always shown beside it in words), and the details and
/// permission pages, which now sit in the content area beside the menu, close when another section is chosen.
/// </summary>
public sealed class AuroraTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Theory]
    [InlineData(AgentLevel.AsksFirst, 0.06)]
    [InlineData(AgentLevel.SomeFreedom, 0.40)]
    [InlineData(AgentLevel.ALotOfFreedom, 0.72)]
    [InlineData(AgentLevel.FullControl, 0.96)]
    public void ThePinSitsWhereTheDesignPutsIt(AgentLevel level, double at)
    {
        FreedomMeter.PinAt(level).ShouldBe(at);
    }

    [Fact]
    public void CantTellHasNoPin()
    {
        FreedomMeter.PinAt(AgentLevel.CantTell).ShouldBeNull();
    }

    [Fact]
    public async Task AnotherSectionClosesTheDetailsAndThePage()
    {
        _tree.InstallProgram(Findings.AgentKind.ClaudeCode);
        var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System, null, null);
        await vm.ScanAsync();

        vm.SelectedTab = MainViewModel.AgentsTab;
        var card = vm.AgentCards.First(c => c.Agent == Findings.AgentKind.ClaudeCode);
        card.OpenDetailsCommand!.Execute(null);
        card.SeeAllCommand!.Execute(null);
        vm.IsAgentOpen.ShouldBeTrue();
        vm.IsPageOpen.ShouldBeTrue();

        vm.SelectedTab = MainViewModel.AgentsTab;
        vm.IsAgentOpen.ShouldBeTrue("choosing the same section keeps them");

        vm.SelectedTab = MainViewModel.FindingsTab;
        vm.IsAgentOpen.ShouldBeFalse();
        vm.IsPageOpen.ShouldBeFalse();
        vm.PageTitle.ShouldBe("Findings");
    }

    /// <summary>
    /// F14.1 (owner): the Agents badge is how many agents there are, in a neutral badge, with a red dot only when one has
    /// full control; the Findings badge is the serious count, red. Both say what they count in words.
    /// </summary>
    [Fact]
    public async Task TheMenuBadgesCountWhatTheySayTheyCount()
    {
        _tree.InstallProgram(Findings.AgentKind.ClaudeCode);
        _tree.InstallProgram(Findings.AgentKind.Codex);
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}");
        var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System, null, null);
        await vm.ScanAsync();

        var installed = vm.AgentCards.Count(c => !c.NotInstalled && !c.IsAccount);
        vm.AgentCount.ShouldBe(installed);
        vm.AgentCount.ShouldBeGreaterThanOrEqualTo(2);
        vm.FullControlCount.ShouldBe(1);
        vm.HasFullControl.ShouldBeTrue();
        vm.AgentsBadgeText.ShouldBe($"{installed} agents, 1 with full control");
        vm.FindingsBadgeText.ShouldBe(vm.HighCount == 1 ? "1 serious finding" : $"{vm.HighCount} serious findings");
    }

    /// <summary>F14c: the status bar, the tray and notifications still ask to open Watch or Protection; that is now the Protection page.</summary>
    [Fact]
    public void OpeningWatchOrProtectionGoesToTheProtectionPageEvenBeforeAScan()
    {
        var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System, null, null);
        vm.ShowStart.ShouldBeTrue();
        vm.ShowMenu.ShouldBeFalse();

        vm.Watch.OpenCommand.Execute(null);

        vm.SelectedTab.ShouldBe(MainViewModel.ProtectionTab);
        vm.Watch.IsOpen.ShouldBeFalse("nothing covers the window any more");
        vm.ShowMenu.ShouldBeTrue();
        vm.ShowStart.ShouldBeFalse();
        vm.PageTitle.ShouldBe("Watch and protection");

        vm.SelectedTab = MainViewModel.OverviewTab;
        vm.ShowStart.ShouldBeTrue("with no scan yet, Command center is the start screen");

        vm.Protection.OpenCommand.Execute(null);
        vm.SelectedTab.ShouldBe(MainViewModel.ProtectionTab);
        vm.Protection.IsOpen.ShouldBeFalse();
    }

    private sealed class Scan(FixtureTree tree) : IScanService
    {
        public Core.IO.ScanEnvironment Environment => tree.Environment;

        Ravionix.AIGuard.Core.Agents.MachineScanResult IScanService.Scan(CancellationToken cancellationToken) => tree.ScanMachine();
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
        public (bool Opened, string? Reason) TryOpen(string path) => (false, "not in tests");
    }
}
