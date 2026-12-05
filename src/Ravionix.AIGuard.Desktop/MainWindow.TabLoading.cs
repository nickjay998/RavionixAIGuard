using System.Diagnostics;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// How long each list tab took to appear in this session, so a PC where it was slow gets placeholder rows next time.
/// Public so a test can stand in for a slow PC.
/// </summary>
public static class TabLoadTimes
{
    private static readonly Dictionary<int, double> Last = [];

    public static double? LastFirstPaintMs(int tab)
    {
        lock (Last)
        {
            return Last.TryGetValue(tab, out var ms) ? ms : null;
        }
    }

    public static void Remember(int tab, double ms)
    {
        lock (Last)
        {
            Last[tab] = ms;
        }
    }

    public static void Forget()
    {
        lock (Last)
        {
            Last.Clear();
        }

        MsPerRow = null;
    }

    /// <summary>
    /// F24.2: the first open in a session has no time yet, so it is estimated from how many rows the list shows. On the
    /// owner-sized fixture (design note §47) the Findings list's 600 rows took about 95 ms (0.16 ms a row) and the
    /// grouped Add-ons list's 100 rows about 33 ms (0.33 ms a row); each is rounded up to be on the safe side.
    /// </summary>
    public static double DefaultMsPerRow(int tab) => tab == ViewModels.MainViewModel.AddOnsTab ? 0.4 : 0.2;

    /// <summary>A per-row cost in place of the default. Settable so a test can stand in for a slow PC.</summary>
    public static double? MsPerRow { get; set; }

    /// <summary>The last time this tab took, or, before it has been opened, an estimate from how many rows it shows.</summary>
    public static double Expected(int tab, int rows) => LastFirstPaintMs(tab) ?? rows * (MsPerRow ?? DefaultMsPerRow(tab));
}

/// <summary>
/// F24.1 (Advisor, owner request): feedback while the Findings or Add-ons list is made. WPF draws on the thread that
/// makes the list, so nothing can appear part-way through; placeholder rows have to go up before the list is made. So
/// each tab's first paint is timed, and when the last one took <see cref="SkeletonFromMs"/> or more (or, before the first
/// open, when <see cref="TabLoadTimes.Expected"/> estimates that much from the list's size), the placeholders
/// are shown first (one cheap frame), then the list is made behind them and replaces them. On a fast PC the list
/// always appears within that time and the placeholders never show. After a second or more, "Loading…" is announced
/// politely. The placeholders pulse gently, not when Windows' "Show animations" is off, and use the theme's line
/// brushes, which are system colours in High Contrast.
/// </summary>
public partial class MainWindow
{
    public const double SkeletonFromMs = 150;

    public const double AnnounceFromMs = 1000;

    private int _loadingTab = -1;

    private void OnTabSelected(int tab)
    {
        var parts = tab switch
        {
            MainViewModel.FindingsTab => (List: (FrameworkElement)FindingsList, Skeleton: FindingsSkeleton, Live: FindingsLoading, Text: "Loading findings…"),
            MainViewModel.AddOnsTab => (List: AddOnsList, Skeleton: AddOnsSkeleton, Live: AddOnsLoading, Text: "Loading add-ons…"),
            _ => default,
        };
        if (parts.List is null)
        {
            return;
        }

        _loadingTab = tab;
        var rows = DataContext is MainViewModel model ? (tab == MainViewModel.FindingsTab ? model.VisibleItems.Count : model.AddOns.Count) : 0;
        var last = TabLoadTimes.Expected(tab, rows);
        if (last < SkeletonFromMs)
        {
            var clock = Stopwatch.StartNew();
            Dispatcher.BeginInvoke(() => TabLoadTimes.Remember(tab, clock.Elapsed.TotalMilliseconds), DispatcherPriority.Loaded);
            return;
        }

        parts.List.Visibility = Visibility.Collapsed;
        parts.Skeleton.Visibility = Visibility.Visible;
        Pulse(parts.Skeleton, true);
        if (last >= AnnounceFromMs)
        {
            parts.Live.Text = parts.Text;
            UIElementAutomationPeer.FromElement(parts.Live)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }

        // Background runs after the placeholders have been drawn; the list is then made, and Loaded runs once it is.
        Dispatcher.BeginInvoke(() =>
        {
            if (_loadingTab != tab)
            {
                Done(parts.List, parts.Skeleton, parts.Live);
                return;
            }

            var clock = Stopwatch.StartNew();
            parts.List.Visibility = Visibility.Visible;
            Dispatcher.BeginInvoke(() =>
            {
                TabLoadTimes.Remember(tab, clock.Elapsed.TotalMilliseconds);
                Done(parts.List, parts.Skeleton, parts.Live);
            }, DispatcherPriority.Loaded);
        }, DispatcherPriority.Background);
    }

    private static void Done(FrameworkElement list, Panel skeleton, TextBlock live)
    {
        list.Visibility = Visibility.Visible;
        Pulse(skeleton, false);
        skeleton.Visibility = Visibility.Collapsed;
        live.Text = string.Empty;
    }

    private static void Pulse(UIElement skeleton, bool on)
    {
        if (!on || !SystemParameters.ClientAreaAnimation)
        {
            skeleton.BeginAnimation(OpacityProperty, null);
            return;
        }

        var pulse = new DoubleAnimation(1, 0.55, TimeSpan.FromMilliseconds(700)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever };
        Timeline.SetDesiredFrameRate(pulse, 30);
        skeleton.BeginAnimation(OpacityProperty, pulse);
    }
}
