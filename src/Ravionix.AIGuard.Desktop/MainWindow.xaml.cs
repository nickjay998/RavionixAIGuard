using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// The report window. All behaviour lives in <see cref="MainViewModel"/>; this only applies the look and keeps
/// keyboard focus inside a panel while it covers the window (the scan in progress, what this scan can't see).
/// </summary>
public partial class MainWindow : Window
{
    private IInputElement? _focusBeforePanel;
    private IInputElement? _focusBeforePage;
    private IInputElement? _focusBeforeAgent;
    private IInputElement? _focusBeforeScan;

    public MainWindow()
    {
        InitializeComponent();
        Theme.Apply(this);
        DataContextChanged += (_, e) =>
        {
            if (e.OldValue is INotifyPropertyChanged old)
            {
                old.PropertyChanged -= OnModelChanged;
            }

            if (e.NewValue is INotifyPropertyChanged model)
            {
                model.PropertyChanged += OnModelChanged;
            }

            if (e.OldValue is MainViewModel oldMain)
            {
                oldMain.AgentsTopRequested -= OnAgentsTop;
                oldMain.ScanFinished -= OnScanFinished;
                oldMain.ScanScreen.PropertyChanged -= OnScanScreenChanged;
                oldMain.Watch.PropertyChanged -= OnWatchChanged;
                oldMain.Protection.PropertyChanged -= OnProtectionChanged;
            }

            if (e.NewValue is MainViewModel main)
            {
                main.AgentsTopRequested += OnAgentsTop;
                main.ScanFinished += OnScanFinished;
                main.ScanScreen.PropertyChanged += OnScanScreenChanged;
                main.Watch.PropertyChanged += OnWatchChanged;
                main.Protection.PropertyChanged += OnProtectionChanged;
            }
        };
        ScanView.SizeChanged += (_, e) => Stack(e.NewSize.Width < NarrowScanWidth);
        Closed += (_, _) =>
        {
            if (DataContext is INotifyPropertyChanged model)
            {
                model.PropertyChanged -= OnModelChanged;
            }
        };
    }

    /// <summary>
    /// F14 motion: the Command center's ring eases in when a scan finishes (scale 0.9 to 1, fading in, 0.45 s). Nothing
    /// moves when Windows' "Show animations" is off.
    /// </summary>
    private void OnScanFinished(object? sender, Core.Agents.MachineScanResult e)
    {
        // F21: the robot is happy for half a minute after a clean scan, then asks for its mood again.
        if (sender is MainViewModel model)
        {
            var happy = new System.Windows.Threading.DispatcherTimer { Interval = Robot.RobotMoods.HappyFor + TimeSpan.FromMilliseconds(100) };
            happy.Tick += (_, _) =>
            {
                happy.Stop();
                model.RefreshRobot();
            };
            happy.Start();
        }

        if (!SystemParameters.ClientAreaAnimation)
        {
            return;
        }

        Dispatcher.BeginInvoke(() =>
        {
            var scale = new System.Windows.Media.ScaleTransform(0.9, 0.9);
            RatingRing.RenderTransform = scale;
            var ease = new System.Windows.Media.Animation.CubicEase { EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut };
            var grow = new System.Windows.Media.Animation.DoubleAnimation(0.9, 1, TimeSpan.FromMilliseconds(450)) { EasingFunction = ease };
            scale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleXProperty, grow);
            scale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleYProperty, grow);
            RatingRing.BeginAnimation(OpacityProperty, new System.Windows.Media.Animation.DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(450)) { EasingFunction = ease });
        }, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    /// <summary>F17: below this width the scan view's panels stack, the radar first (the window's minimum is 1024).</summary>
    public const double NarrowScanWidth = 1100;

    /// <summary>
    /// F15/F17 scan motion: while a scan runs, the radar's sweep turns once every 2.4 s and two rings spread out from the
    /// shield, one after the other. It runs only while scanning, at 30 frames a second. With Windows' "Show animations"
    /// off the sweep and rings are not shown at all; the outer ring still fills by stages. On "Scan complete" the sweep
    /// goes, so nothing looks frozen mid-turn.
    /// </summary>
    private void ScanMotion(bool on)
    {
        var moving = on && SystemParameters.ClientAreaAnimation;
        if (moving)
        {
            ScanSweep.SetResourceReference(VisibilityProperty, Theme.DecorKey);
        }
        else
        {
            ScanSweep.Visibility = Visibility.Collapsed;
        }

        var turn = new System.Windows.Media.Animation.DoubleAnimation(0, 360, TimeSpan.FromMilliseconds(2400)) { RepeatBehavior = System.Windows.Media.Animation.RepeatBehavior.Forever };
        System.Windows.Media.Animation.Timeline.SetDesiredFrameRate(turn, 30);
        ScanSweepTurn.BeginAnimation(System.Windows.Media.RotateTransform.AngleProperty, moving ? turn : null);
        Ripple(ScanRipple1, on, TimeSpan.Zero);
        Ripple(ScanRipple2, on, TimeSpan.FromMilliseconds(1200));
    }

    /// <summary>F17: a narrow window stacks the scan view's panels; a wide one puts them side by side.</summary>
    private void Stack(bool narrow)
    {
        System.Windows.Controls.Grid.SetColumn(ScanRight, narrow ? 0 : 2);
        System.Windows.Controls.Grid.SetRow(ScanRight, narrow ? 1 : 0);
        System.Windows.Controls.Grid.SetColumnSpan(ScanRight, narrow ? 3 : 1);
        System.Windows.Controls.Grid.SetColumnSpan(ScanLeft, narrow ? 3 : 1);
        ScanRight.Margin = narrow ? new Thickness(0, 24, 0, 0) : new Thickness(0);
        ScanGapColumn.Width = new GridLength(narrow ? 0 : 40);
        ScanRightColumn.Width = narrow ? new GridLength(0) : new GridLength(1.15, GridUnitType.Star);
        Radar.Width = Radar.Height = narrow ? 220 : 300;
    }

    /// <summary>
    /// F17: "Scan complete" moves the keyboard to See results; a new announcement is read out politely (the view model
    /// already keeps them a few seconds apart).
    /// </summary>
    private void OnScanScreenChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ScanScreenViewModel.IsComplete) && sender is ScanScreenViewModel { IsComplete: true })
        {
            Dispatcher.BeginInvoke(() => SeeResults.Focus(), System.Windows.Threading.DispatcherPriority.Loaded);
        }

        if (e.PropertyName == nameof(ScanScreenViewModel.LiveText))
        {
            System.Windows.Automation.Peers.UIElementAutomationPeer.FromElement(ScanLive)?
                .RaiseAutomationEvent(System.Windows.Automation.Peers.AutomationEvents.LiveRegionChanged);
        }
    }

    private static void Ripple(System.Windows.Shapes.Ellipse ring, bool on, TimeSpan delay)
    {
        var scale = (System.Windows.Media.ScaleTransform)ring.RenderTransform;
        if (!on || !SystemParameters.ClientAreaAnimation)
        {
            scale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleXProperty, null);
            scale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleYProperty, null);
            ring.BeginAnimation(OpacityProperty, null);
            return;
        }

        var period = TimeSpan.FromMilliseconds(2400);
        var ease = new System.Windows.Media.Animation.CubicEase { EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut };
        System.Windows.Media.Animation.DoubleAnimation Run(double from, double to) =>
            new(from, to, period) { BeginTime = delay, EasingFunction = ease, RepeatBehavior = System.Windows.Media.Animation.RepeatBehavior.Forever };

        var grow = Run(0.55, 1.05);
        var fade = Run(0.6, 0);
        System.Windows.Media.Animation.Timeline.SetDesiredFrameRate(grow, 30);
        System.Windows.Media.Animation.Timeline.SetDesiredFrameRate(fade, 30);
        scale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleXProperty, grow);
        scale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleYProperty, grow);
        ring.BeginAnimation(OpacityProperty, fade);
    }

    /// <summary>The AI agents tile: the Agents tab from its top, once the tab has been laid out.</summary>
    private void OnAgentsTop(object? sender, EventArgs e) =>
        Dispatcher.BeginInvoke(() => AgentsScroll.ScrollToTop(), System.Windows.Threading.DispatcherPriority.Loaded);

    /// <summary>F14: Watch and Protection are a page now (the model switches to it); the window only re-checks what is covered.</summary>
    private void OnWatchChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(WatchViewModel.IsOpen) && DataContext is MainViewModel model)
        {
            Enable(model);
        }
    }

    private void OnProtectionChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ProtectionViewModel.IsOpen) && DataContext is MainViewModel model)
        {
            Enable(model);
        }
    }

    private void Enable(MainViewModel model)
    {
        var covered = model.IsCannotSeeOpen || model.IsSearchOptionsOpen || model.IsScanViewOpen || model.Watch.IsOpen || model.Protection.IsOpen;
        Main.IsEnabled = !covered && !model.IsPageOpen && !model.IsAgentOpen;
        AgentPanel.IsEnabled = !covered && !model.IsPageOpen;
        PagePanel.IsEnabled = !covered;
    }

    private void OnModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (sender is MainViewModel selected && e.PropertyName == nameof(MainViewModel.SelectedTab))
        {
            OnTabSelected(selected.SelectedTab);
            return;
        }

        if (sender is not MainViewModel model || e.PropertyName is not (nameof(MainViewModel.IsCannotSeeOpen) or nameof(MainViewModel.IsSearchOptionsOpen) or nameof(MainViewModel.IsScanning) or nameof(MainViewModel.IsScanViewOpen) or nameof(MainViewModel.IsPageOpen) or nameof(MainViewModel.IsAgentOpen)))
        {
            return;
        }

        Enable(model);

        if (e.PropertyName == nameof(MainViewModel.IsScanning))
        {
            ScanMotion(model.IsScanLive);
            return;
        }

        // F17: the scan view takes the keyboard on Cancel, and gives it back when it closes.
        if (e.PropertyName == nameof(MainViewModel.IsScanViewOpen))
        {
            if (model.IsScanViewOpen)
            {
                _focusBeforeScan ??= Keyboard.FocusedElement;
                Dispatcher.BeginInvoke(() => CancelScan.Focus(), System.Windows.Threading.DispatcherPriority.Loaded);
            }
            else
            {
                var back = _focusBeforeScan;
                _focusBeforeScan = null;
                Dispatcher.BeginInvoke(() => (back is UIElement { IsVisible: true } ? back : Tabs)?.Focus(), System.Windows.Threading.DispatcherPriority.Loaded);
            }

            return;
        }

        // F8.5: an agent's details take focus on Back, from the top, and give it back to the same card.
        if (e.PropertyName == nameof(MainViewModel.IsAgentOpen))
        {
            if (model.IsAgentOpen)
            {
                _focusBeforeAgent = Keyboard.FocusedElement;
                AgentScroll.ScrollToTop();
                Dispatcher.BeginInvoke(() => AgentBack.Focus());
            }
            else
            {
                var back = _focusBeforeAgent;
                _focusBeforeAgent = null;
                Dispatcher.BeginInvoke(() => back?.Focus());
            }

            return;
        }

        // F8.3: the permissions page takes focus on Back, and gives it back where it was.
        if (e.PropertyName == nameof(MainViewModel.IsPageOpen))
        {
            if (model.IsPageOpen)
            {
                _focusBeforePage ??= Keyboard.FocusedElement;
                Dispatcher.BeginInvoke(() => PageBack.Focus());
            }
            else
            {
                var back = _focusBeforePage;
                _focusBeforePage = null;
                Dispatcher.BeginInvoke(() => back?.Focus());
            }

            return;
        }

        // F25: the scan type panel works like the one below; it starts on Close, and Escape closes it.
        if (e.PropertyName == nameof(MainViewModel.IsSearchOptionsOpen))
        {
            if (model.IsSearchOptionsOpen)
            {
                _focusBeforePanel = Keyboard.FocusedElement;
                Dispatcher.BeginInvoke(() => CloseSearchOptions.Focus());
            }
            else
            {
                var back = _focusBeforePanel;
                _focusBeforePanel = null;
                Dispatcher.BeginInvoke(() => (back is UIElement { IsVisible: true } ? back : Tabs)?.Focus());
            }

            return;
        }

        if (e.PropertyName == nameof(MainViewModel.IsCannotSeeOpen))
        {
            if (model.IsCannotSeeOpen)
            {
                _focusBeforePanel = Keyboard.FocusedElement;
                Dispatcher.BeginInvoke(() => CloseCannotSee.Focus());
            }
            else
            {
                var back = _focusBeforePanel;
                _focusBeforePanel = null;
                Dispatcher.BeginInvoke(() => back?.Focus());
            }
        }
    }
}
