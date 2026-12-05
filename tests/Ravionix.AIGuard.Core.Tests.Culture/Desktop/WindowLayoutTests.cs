using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Threading;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Tests.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// M6d F4, M6e F5, F6: no window text is cut off, on the start screen or any of the five tabs, in the dark look and in High Contrast. The real window is laid out (never shown) after a scan with many
/// findings and a fix in the undo list, at its smallest size and at its default size. WPF lays out in
/// device-independent units, so 150% scaling on a 1366x768 or 1920x1080 screen gives a window no smaller
/// than the minimum size tested here. A line that does not wrap must have room for all of its text, and
/// no text may sit past the window's right edge. It lives in the culture project because WPF needs real
/// culture data, as the desktop app has; the invariant test project cannot show a window.
/// </summary>
public sealed partial class WindowLayoutTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Theory]
    [InlineData(1024, 700)]
    [InlineData(1240, 780)]
    public void NoTextIsCutOff(double width, double height)
    {
        SecretsAcceptanceTests.PlantNineKeys(_tree, new FakeSecrets(7));
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");

        var problems = OnSta(() =>
        {
            var vm = new MainViewModel(
                new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
                new SettingsFixService(_tree.Environment, TimeProvider.System), new Yes());
            vm.ScanAsync().GetAwaiter().GetResult();
            vm.SelectedItem = vm.Items.Single(i => i.HasOneClickFix && i.RuleId == "CC-MODE-BYPASS");
            vm.FixCommand.Execute(null);
            vm.Fixes.ShouldNotBeEmpty("the undo list has a long row to lay out");
            vm.SelectedItem = vm.Items.First(i => i.HasOneClickFix);
            vm.SelectedAddOn = vm.AddOns.OrderByDescending(a => a.ProblemCount).First();

            var window = OffScreen(vm, width, height);
            try
            {
                var problems = new List<string>();
                foreach (var tab in new[] { MainViewModel.OverviewTab, MainViewModel.AgentsTab, MainViewModel.AddOnsTab, MainViewModel.FindingsTab, MainViewModel.HistoryTab, MainViewModel.ProtectionTab })
                {
                    vm.SelectedTab = tab;
                    window.UpdateLayout();
                    problems.AddRange(CutOff(window, tab == MainViewModel.HistoryTab ? 6 : 15).Select(p => $"tab {tab}: {p}"));
                }

                // The add-on list is grouped by agent in the window and shows every add-on.
                vm.SelectedTab = MainViewModel.AddOnsTab;
                window.UpdateLayout();
                var list = Descendants(window).OfType<ListBox>().Single(l => System.Windows.Automation.AutomationProperties.GetName(l) == "Add-ons, grouped by agent");
                list.Items.Count.ShouldBe(vm.AddOns.Count);
                vm.AddOns.Count.ShouldBeGreaterThan(0);
                list.Items.Groups!.Count.ShouldBe(vm.AddOns.Select(a => a.AgentName).Distinct().Count());

                return problems;
            }
            finally
            {
                window.Close();
            }
        });

        problems.ShouldBeEmpty();
    }

    /// <summary>
    /// F6: the start screen before a scan, and every tab in High Contrast, where every brush is a system colour
    /// (the PC's own setting is not changed: the window is given the High Contrast look directly).
    /// </summary>
    [Theory]
    [InlineData(1024, 700)]
    [InlineData(1240, 780)]
    public void TheStartScreenAndTheHighContrastLookFit(double width, double height)
    {
        _tree.Write(Path.Combine(_tree.ClaudeDir, "settings.json"), "{\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n");

        var problems = OnSta(() =>
        {
            var vm = new MainViewModel(
                new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
                new SettingsFixService(_tree.Environment, TimeProvider.System), new Yes());
            var start = OffScreen(vm, width, height);
            List<string> problems;
            try
            {
                problems = [.. CutOff(start, minimum: 8).Select(p => $"start: {p}")];
                vm.IsCannotSeeOpen = true;
                start.UpdateLayout();
                problems.AddRange(CutOff(start, minimum: 8).Select(p => $"can't see: {p}"));
                vm.IsCannotSeeOpen = false;
            }
            finally
            {
                start.Close();
            }

            vm = new MainViewModel(
                new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System,
                new SettingsFixService(_tree.Environment, TimeProvider.System), new Yes());
            vm.ScanAsync().GetAwaiter().GetResult();
            var window = OffScreen(vm, width, height);
            try
            {
                Theme.Refresh(window, highContrast: true);
                window.Resources["Brush.Ground"].ShouldBe(SystemColors.WindowBrush);
                window.Resources[Theme.DecorKey].ShouldBe(Visibility.Collapsed, "F14: no glows or art in High Contrast");
                window.Resources["Brush.Accent"].ShouldBe(SystemColors.HighlightBrush);
                foreach (var tab in new[] { MainViewModel.OverviewTab, MainViewModel.AgentsTab, MainViewModel.AddOnsTab, MainViewModel.FindingsTab, MainViewModel.HistoryTab, MainViewModel.ProtectionTab })
                {
                    vm.SelectedTab = tab;
                    window.UpdateLayout();
                    problems.AddRange(CutOff(window, minimum: 3).Select(p => $"high contrast tab {tab}: {p}"));
                }

                Theme.Refresh(window, highContrast: false);
                ((SolidColorBrush)window.Resources["Brush.Ground"]).Color.ShouldBe(Color.FromRgb(0x0A, 0x0E, 0x1F), "the Aurora brushes from Theme.xaml are back");
                window.Resources[Theme.DecorKey].ShouldBe(Visibility.Visible);
                return problems;
            }
            finally
            {
                window.Close();
            }
        });

        problems.ShouldBeEmpty();
    }

    [Fact]
    public void CancelScanShowsOnlyWhileAScanRuns()
    {
        using var gate = new ManualResetEventSlim();
        var seen = OnSta(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var vm = new MainViewModel(new Scan(_tree, gate), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            var window = OffScreen(vm, 1240, 780);
            var before = Cancel(window).Visibility;

            var scan = vm.ScanAsync();
            window.UpdateLayout();
            var during = Cancel(window).Visibility;

            gate.Set();
            var frame = new DispatcherFrame();
            scan.ContinueWith(_ => frame.Continue = false, TaskScheduler.Default);
            Dispatcher.PushFrame(frame);
            window.UpdateLayout();
            var after = Cancel(window).Visibility;
            window.Close();
            return (before, during, after);
        });

        seen.before.ShouldBe(Visibility.Collapsed);
        seen.during.ShouldBe(Visibility.Visible);
        seen.after.ShouldBe(Visibility.Collapsed);
    }

    private static readonly string[] ManyTools = ["Claude Code", "Claude Desktop", "Cursor", "VS Code", "GitHub Copilot CLI", "Codex", "Gemini CLI", "Windsurf", "OpenClaw", "LM Studio"];

    /// <summary>
    /// F17: the full-screen scan view fits at the smallest window (its panels stacked) and the default one (side by side),
    /// mid-scan with the longest row words, tools and feed lines, and again on "Scan complete".
    /// </summary>
    [Theory]
    [InlineData(1024, 700)]
    [InlineData(1240, 780)]
    public void TheScanViewFits(double width, double height)
    {
        using var gate = new ManualResetEventSlim();
        var problems = OnSta(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
            var vm = new MainViewModel(new Scan(_tree, gate), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            var window = OffScreen(vm, width, height);
            var scan = vm.ScanAsync();
            foreach (var stage in Enum.GetValues<Core.Projects.ScanStage>())
            {
                vm.ScanScreen.Apply(new Core.Projects.ScanProgress("…") { Stage = stage, State = Core.Projects.StageState.Running });
                vm.ScanScreen.Apply(new Core.Projects.ScanProgress("Stopped early") { Stage = stage, State = Core.Projects.StageState.StoppedEarly, Count = 1234 });
            }

            foreach (var tool in ManyTools)
            {
                vm.ScanScreen.Apply(new Core.Projects.ScanProgress(tool) { Tool = tool });
            }

            for (var i = 0; i < 12; i++)
            {
                var title = $"A tool server in C:\\Users\\someone\\projects\\very-long-project-name-{i}\\.mcp.json runs a downloaded package without asking first";
                vm.ScanScreen.Apply(new Core.Projects.ScanProgress(title) { Found = new Core.Projects.FoundItem(title, (Findings.Severity)(1 + (i % 3))) });
            }

            window.UpdateLayout();
            var found = CutOff(window).Select(p => "scanning: " + p).ToList();

            gate.Set();
            var frame = new DispatcherFrame();
            scan.ContinueWith(_ => frame.Continue = false, TaskScheduler.Default);
            Dispatcher.PushFrame(frame);
            window.UpdateLayout();
            vm.IsScanViewOpen.ShouldBeTrue("a scan the user started stays on Scan complete");
            found.AddRange(CutOff(window).Select(p => "complete: " + p));
            window.Close();
            return found;
        });

        problems.ShouldBeEmpty();
    }

    /// <summary>The real window, shown far off screen without taking focus, so its templates are built and laid out.</summary>
    private static MainWindow OffScreen(MainViewModel vm, double width, double height)
    {
        var window = new MainWindow
        {
            DataContext = vm,
            Width = width,
            Height = height,
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -32000,
            Top = -32000,
            ShowActivated = false,
            ShowInTaskbar = false,
        };
        window.Show();
        window.UpdateLayout();
        return window;
    }

    private static Button Cancel(DependencyObject root) =>
        Descendants(root).OfType<Button>().Single(b => System.Windows.Automation.AutomationProperties.GetName(b) == "Cancel scan");

    private static List<string> CutOff(Window window, int minimum = 15)
    {
        var problems = new List<string>();
        var content = (FrameworkElement)window.Content;
        var width = content.ActualWidth;
        var checkedCount = 0;
        foreach (var text in Descendants(window).OfType<TextBlock>())
        {
            if (string.IsNullOrEmpty(text.Text) || !Shown(text))
            {
                continue;
            }

            checkedCount++;
            var label = text.Text.Length > 60 ? text.Text[..60] : text.Text;
            // F14 calm: a one-line text ellipsised on purpose, with the whole text in its tooltip, is not cut off.
            if (text.TextWrapping == TextWrapping.NoWrap && !(text.TextTrimming != TextTrimming.None && text.ToolTip is not null))
            {
                // An AccessText's own text keeps the underscore that marks its access key; it is not drawn.
                var shownText = VisualTreeHelper.GetParent(text) is AccessText ? text.Text.Replace("_", string.Empty, StringComparison.Ordinal) : text.Text;
                var natural = new TextBlock { Text = shownText, FontFamily = text.FontFamily, FontSize = text.FontSize, FontWeight = text.FontWeight, FontStyle = text.FontStyle };
                natural.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                if (natural.DesiredSize.Width > text.ActualWidth + 0.5)
                {
                    problems.Add($"does not fit ({natural.DesiredSize.Width:F0} > {text.ActualWidth:F0}): {label}");
                }
            }

            var right = text.TransformToAncestor(content).TransformBounds(new Rect(text.RenderSize)).Right;
            if (right > width + 0.5)
            {
                problems.Add($"past the right edge ({right:F0} > {width:F0}): {label}");
            }

            if (ClippedBy(text, window) is { } parent)
            {
                problems.Add($"cut off by a {parent}: {label}");
            }
        }

        checkedCount.ShouldBeGreaterThan(minimum, "the tab was laid out with its content");
        return problems;
    }

    private static bool Shown(DependencyObject element)
    {
        for (var e = element; e is not null; e = VisualTreeHelper.GetParent(e))
        {
            if (e is UIElement { Visibility: not Visibility.Visible })
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// WPF keeps an element that does not fit at its full size and clips it at the edge of the space it was
    /// given. The first parent whose clip cuts the text on the right is returned (a clip on the bottom is a
    /// scrolling list or panel, which is fine).
    /// </summary>
    private static string? ClippedBy(FrameworkElement text, Window window)
    {
        for (var e = VisualTreeHelper.GetParent(text); e is not null && e != window; e = VisualTreeHelper.GetParent(e))
        {
            if (e is not FrameworkElement parent)
            {
                continue;
            }

            var clip = LayoutInformation.GetLayoutClip(parent) ?? (parent.ClipToBounds ? new RectangleGeometry(new Rect(parent.RenderSize)) : null);
            if (clip is not null && text.TransformToAncestor(parent).TransformBounds(new Rect(text.RenderSize)).Right > clip.Bounds.Right + 0.5)
            {
                return parent.GetType().Name;
            }
        }

        return null;
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var deeper in Descendants(child))
            {
                yield return deeper;
            }
        }
    }

    private static T OnSta<T>(Func<T> work)
    {
        T result = default!;
        Exception? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                result = work();
            }
#pragma warning disable CA1031 // Rethrown on the test thread.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                error = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        return error is null ? result : throw new InvalidOperationException("The window test failed on its UI thread.", error);
    }

    private sealed class Yes : IConfirmService
    {
        public bool Confirm(string title, string message) => true;
    }

    private sealed class Scan(FixtureTree tree, ManualResetEventSlim? gate = null) : IScanService
    {
        public ScanEnvironment Environment => tree.Environment;

        MachineScanResult IScanService.Scan(CancellationToken cancellationToken)
        {
            gate?.Wait(TimeSpan.FromSeconds(30), cancellationToken);
            return tree.ScanMachine();
        }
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
