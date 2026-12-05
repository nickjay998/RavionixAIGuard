using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F24.1: placeholder rows while a list tab is made, only where it was slow. A slow PC is stood in for by recording a
/// slow last open (the injected delay); a fast one by recording nothing or a fast open.
/// </summary>
public sealed partial class WindowLayoutTests
{
    [Fact]
    public void OnASlowPcPlaceholderRowsShowFirstAndAreThenReplacedByTheList()
    {
        var result = _tree.ScanMachine([.. PlantOwnerSizedPc(_tree)]);
        var seen = OnSta(() =>
        {
            TabLoadTimes.Forget();
            var vm = new MainViewModel(new FixedScan(_tree, result), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SeeResultsCommand.Execute(null);
            var window = OffScreen(vm, 1240, 780);
            try
            {
                var steps = new List<string>();
                foreach (var (tab, list, skeleton, live, slowMs) in new[]
                {
                    (MainViewModel.FindingsTab, "FindingsList", "FindingsSkeleton", "FindingsLoading", 400.0),
                    (MainViewModel.AddOnsTab, "AddOnsList", "AddOnsSkeleton", "AddOnsLoading", 1500.0),
                })
                {
                    TabLoadTimes.Remember(tab, slowMs);
                    vm.SelectedTab = tab;
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
                    steps.Add($"{tab} first frame: skeleton {Shown(window, skeleton)}, list {Shown(window, list)}, live '{((TextBlock)window.FindName(live)).Text}'");

                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                    var rows = ((ListBox)window.FindName(list)).Items.Count;
                    steps.Add($"{tab} loaded: skeleton {Shown(window, skeleton)}, list {Shown(window, list)}, live '{((TextBlock)window.FindName(live)).Text}', rows {rows > 0}");

                    // This open's real time replaced the injected one. When it is quick, the next open goes straight to the list
                    // (set here rather than measured, so a busy test machine can't make it flaky).
                    steps.Add($"{tab} measured: {TabLoadTimes.LastFirstPaintMs(tab) != slowMs}");
                    TabLoadTimes.Remember(tab, 40);
                    vm.SelectedTab = MainViewModel.OverviewTab;
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                    vm.SelectedTab = tab;
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
                    steps.Add($"{tab} next open: skeleton {Shown(window, skeleton)}");
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                }

                return steps;
            }
            finally
            {
                window.Close();
                TabLoadTimes.Forget();
            }
        });

        seen.ShouldBe(
        [
            "2 first frame: skeleton True, list False, live ''",
            "2 loaded: skeleton False, list True, live '', rows True",
            "2 measured: True",
            "2 next open: skeleton False",
            "3 first frame: skeleton True, list False, live 'Loading add-ons…'",
            "3 loaded: skeleton False, list True, live '', rows True",
            "3 measured: True",
            "3 next open: skeleton False",
        ]);
    }

    /// <summary>F24.2: before a tab has ever been opened, its time is estimated from the list's size.</summary>
    [Fact]
    public void TheFirstOpenIsEstimatedFromTheListsSize()
    {
        var result = _tree.ScanMachine([.. PlantOwnerSizedPc(_tree)]);
        var seen = OnSta(() =>
        {
            var vm = new MainViewModel(new FixedScan(_tree, result), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SeeResultsCommand.Execute(null);
            var window = OffScreen(vm, 1240, 780);
            try
            {
                var steps = new List<string>();
                foreach (var msPerRow in new double?[] { null, 10.0 })
                {
                    TabLoadTimes.Forget();
                    TabLoadTimes.MsPerRow = msPerRow;
                    var expected = TabLoadTimes.Expected(MainViewModel.FindingsTab, vm.VisibleItems.Count);
                    vm.SelectedTab = MainViewModel.OverviewTab;
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                    vm.SelectedTab = MainViewModel.FindingsTab;
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
                    steps.Add($"{msPerRow?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "default"} ms a row, {(expected >= 150 ? "slow" : "quick")}: skeleton {Shown(window, "FindingsSkeleton")}, live '{((TextBlock)window.FindName("FindingsLoading")).Text}'");
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                }

                return steps;
            }
            finally
            {
                window.Close();
                TabLoadTimes.Forget();
            }
        });

        seen.ShouldBe(
        [
            "default ms a row, quick: skeleton False, live ''",
            "10 ms a row, slow: skeleton True, live 'Loading findings…'",
        ]);
    }

    [Fact]
    public void OnAFastPcThePlaceholdersNeverShow()
    {
        var shown = OnSta(() =>
        {
            TabLoadTimes.Forget();
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SeeResultsCommand.Execute(null);
            var window = OffScreen(vm, 1240, 780);
            try
            {
                var any = false;
                foreach (var tab in new[] { MainViewModel.FindingsTab, MainViewModel.AddOnsTab, MainViewModel.FindingsTab })
                {
                    TabLoadTimes.Remember(tab, 40);
                    vm.SelectedTab = tab;
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
                    any |= Shown(window, "FindingsSkeleton") || Shown(window, "AddOnsSkeleton");
                    window.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
                }

                return any;
            }
            finally
            {
                window.Close();
                TabLoadTimes.Forget();
            }
        });

        shown.ShouldBeFalse();
    }

    private static bool Shown(Window window, string name) => ((UIElement)window.FindName(name)).Visibility == Visibility.Visible;
}
