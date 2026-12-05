using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Native;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F22c: the startup hardening, applied to this test process the way Program.Main applies it to the app, and read back
/// from Windows. It can't be undone, so the WPF window tests that run after it in this process run hardened too. This
/// test then builds the main window off-screen and walks its automation tree, so WPF, its native DLLs and the
/// accessibility peers are shown to work under the policies.
/// </summary>
public sealed partial class WindowLayoutTests
{
    [Fact]
    public void StartupHardeningIsAppliedAndWindowsReportsItBack()
    {
        var steps = StartupHardening.Apply();

        steps.Select(s => s.Name).ShouldBe(
        [
            "DLLs only from the app and System32",
            "No DLLs from the current folder",
            "No images from shares or low-integrity places",
            "Invalid handles stop the app",
            "Old add-in points off",
        ]);
        steps.Where(s => !s.Applied).ShouldBeEmpty(string.Join(", ", steps.Where(s => !s.Applied).Select(s => $"{s.Name} ({s.Error})")));
        StartupHardening.ReadBack().ShouldBe(new MitigationReadBack(
            NoRemoteImages: true,
            NoLowMandatoryLabelImages: true,
            PreferSystem32Images: true,
            StrictHandleCheck: true,
            ExtensionPointsDisabled: true));

        var (names, unnamed) = OnSta(() =>
        {
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SeeResultsCommand.Execute(null);
            vm.Protection.Hardening = steps;
            var window = OffScreen(vm, 1240, 780);
            try
            {
                vm.SelectedTab = MainViewModel.ProtectionTab;
                window.UpdateLayout();
                return Reachable(window);
            }
            finally
            {
                window.Close();
            }
        });

        names.ShouldContain("How AI Guard protects itself");
        names.ShouldContain(n => n.StartsWith("Code it loads", StringComparison.Ordinal));
        unnamed.ShouldBeEmpty();
    }

    [Fact]
    public void TheProtectionPageSaysWhatHardeningDid()
    {
        ProtectionViewModel.HardeningLayer([]).ShouldBe(new ProtectionLayer("Code it loads", "Not set up in this run.", false));

        var all = ProtectionViewModel.HardeningLayer([new("DLLs only from the app and System32", true, 0), new("Old add-in points off", true, 0)]);
        all.IsOn.ShouldBeTrue();
        all.Text.ShouldStartWith("Only from AI Guard's own folder and Windows.");

        var partly = ProtectionViewModel.HardeningLayer([new("DLLs only from the app and System32", true, 0), new("Old add-in points off", false, 87)]);
        partly.IsOn.ShouldBeFalse();
        partly.Text.ShouldBe("Partly limited: Windows didn't accept \"old add-in points off\". The rest is on.");
    }
}
