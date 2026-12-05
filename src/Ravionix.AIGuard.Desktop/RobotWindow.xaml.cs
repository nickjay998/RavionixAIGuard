using System.Windows;
using System.Windows.Input;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// F21b: the desktop robot. Its mood is the window's (the same <see cref="MainViewModel.RobotMood"/>); its choices are
/// Watch's. It is shown only while <see cref="WatchViewModel.RobotShowing"/>, placed by <see cref="RobotPlacement"/>,
/// and never changes anything itself: a click opens AI Guard, and the menu only starts a scan (F28, read only), opens
/// AI Guard, hides it, opens its settings or turns it off.
/// </summary>
public partial class RobotWindow : Window, IRobotSurface
{
    /// <summary>F21c: room for the bubble above the robot.</summary>
    public const double BubbleRoom = 170;

    private const string IdleTip = "AI Guard: click to open, right-click for options";

    private readonly System.Windows.Threading.DispatcherTimer _infoTimer = new() { Interval = RobotNotices.InfoFor };
    private Action<RobotAnswer>? _answered;
    private RobotNotice? _notice;
    private readonly MainViewModel _model;
    private readonly Action _open;
    private readonly Func<Rect> _workArea;
    private Point _down;

    /// <param name="owner">A hidden window that owns this one, so it has no taskbar button and is not in Alt-Tab.</param>
    /// <param name="open">Brings AI Guard's window forward.</param>
    /// <param name="workArea">Where to dock: the primary monitor's work area (tests and renders pass one off the screen).</param>
    public RobotWindow(MainViewModel model, Window owner, Action open, Func<Rect>? workArea = null)
    {
        _workArea = workArea ?? (() => SystemParameters.WorkArea);
        ArgumentNullException.ThrowIfNull(model);
        InitializeComponent();
        _model = model;
        _open = open ?? throw new ArgumentNullException(nameof(open));
        Owner = owner;
        DataContext = model;
        Theme.Apply(this);
        _infoTimer.Tick += (_, _) => HideNotice();
        Robot.MouseLeftButtonDown += (_, e) => _down = e.GetPosition(this);
        Robot.MouseLeftButtonUp += (_, e) =>
        {
            // A click, not the end of a drag.
            if ((e.GetPosition(this) - _down).Length < 6)
            {
                _open();
            }
        };
        model.Watch.RobotChanged += (_, _) => Place();
        model.Watch.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(WatchViewModel.RobotShowing))
            {
                Place();
            }
        };
        SystemParameters.StaticPropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(SystemParameters.WorkArea))
            {
                Dispatcher.BeginInvoke(Place);
            }
        };
    }

    /// <summary>Shows the robot docked to its corner, or hides it, from Watch's current choices.</summary>
    public void Place()
    {
        var watch = _model.Watch;
        if (!watch.RobotShowing)
        {
            Hide();
            return;
        }

        var size = RobotPlacement.SizeOf(watch.RobotSize);
        var area = _workArea();
        var at = RobotPlacement.For(area, watch.RobotSize, watch.RobotSide);
        var bubble = Bubble.Visibility == Visibility.Visible;
        Robot.Side = watch.RobotSide;
        RobotRow.Height = new GridLength(size.Height);
        Robot.HorizontalAlignment = watch.RobotSide == RobotSide.Left ? HorizontalAlignment.Left : HorizontalAlignment.Right;
        Robot.Width = size.Width;
        Bubble.HorizontalAlignment = Robot.HorizontalAlignment;
        BubbleTail.HorizontalAlignment = Robot.HorizontalAlignment;
        BubbleTail.Margin = watch.RobotSide == RobotSide.Left ? new Thickness(34, 0, 0, 0) : new Thickness(0, 0, 34, 0);

        // With a bubble the window is wider and taller, growing up and away from its edge; the robot stays put.
        Width = bubble ? Math.Max(size.Width, Bubble.Width + Bubble.Margin.Left + Bubble.Margin.Right) : size.Width;
        Height = size.Height + (bubble ? BubbleRoom : 0);
        Left = watch.RobotSide == RobotSide.Left ? area.Left : area.Right - Width;
        Top = at.Y - (bubble ? BubbleRoom : 0);
        if (!IsVisible)
        {
            Show();
        }
    }

    /// <summary>
    /// F21c: shows a Watch alert: a bubble with the style's buttons (or, for "Colour only", the words when pointed at),
    /// a little hop, and a polite announcement. A bubble that doesn't ask anything hides by itself.
    /// </summary>
    public void ShowNotice(RobotNotice notice, Action<RobotAnswer> answered)
    {
        ArgumentNullException.ThrowIfNull(notice);
        _notice = notice;
        _answered = answered;
        Robot.ToolTip = notice.Spoken;
        _infoTimer.Stop();
        if (notice.ShowBubble)
        {
            // A serious alert's bubble has the red edge of the robot's alert; a check-soon one stays neutral.
            BubbleCard.SetResourceReference(System.Windows.Controls.Border.BorderBrushProperty, notice.TurnRed ? "Brush.Urgent" : "Brush.LineStrong");
            BubbleTitle.Text = notice.Title;
            BubbleText.Text = notice.Text;
            // F28: a shortened folder's full path, when pointed at.
            BubbleText.ToolTip = notice.Detail.Length > 0 ? notice.Detail : null;
            BubbleButtons.ItemsSource = notice.Buttons;
            BubbleSpoken.Text = notice.Spoken;
            Bubble.Visibility = Visibility.Visible;
            Place();
            System.Windows.Automation.Peers.UIElementAutomationPeer.FromElement(BubbleSpoken)?
                .RaiseAutomationEvent(System.Windows.Automation.Peers.AutomationEvents.LiveRegionChanged);
            HopToBubble();
            if (!notice.StaysUntilAnswered)
            {
                _infoTimer.Start();
            }
        }
    }

    /// <summary>F21c: the bubble goes (answered, timed out, or AI Guard was opened); the robot keeps its mood.</summary>
    public void HideNotice()
    {
        _infoTimer.Stop();
        _notice = null;
        _answered = null;
        Robot.ToolTip = IdleTip;
        if (Bubble.Visibility == Visibility.Visible)
        {
            Bubble.Visibility = Visibility.Collapsed;
            BubbleButtons.ItemsSource = null;
            Place();
        }
    }

    /// <summary>F21c: the notice on show now, if any (for tests and the tray).</summary>
    public RobotNotice? Notice => _notice;

    private void OnAnswer(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: RobotButton button } && _answered is { } answered)
        {
            answered(button.Answer);
        }
    }

    // A small hop up towards the bubble as it pops out (not with Windows' animations off).
    private void HopToBubble()
    {
        if (!SystemParameters.ClientAreaAnimation)
        {
            return;
        }

        var hop = new System.Windows.Media.Animation.DoubleAnimation(0, -14, TimeSpan.FromMilliseconds(220)) { AutoReverse = true };
        Hop.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, hop);
    }

    /// <summary>F21c.1: a bubble is up (the tray offers "Answer the robot").</summary>
    public bool Asking => Bubble.Visibility == Visibility.Visible;

    /// <summary>
    /// F21c.1: the keyboard way to the bubble (the tray's "Answer the robot"): the window takes focus for this once and
    /// the primary button has it; Tab cycles the buttons, Esc closes the bubble without answering.
    /// </summary>
    public void FocusAnswers()
    {
        if (!Asking)
        {
            return;
        }

        Activate();
        UpdateLayout();
        var buttons = Descendants(BubbleButtons).OfType<System.Windows.Controls.Button>().ToList();
        (buttons.FirstOrDefault(b => b.DataContext is RobotButton { Primary: true }) ?? buttons.FirstOrDefault())?.Focus();
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (var i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = System.Windows.Media.VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var deeper in Descendants(child))
            {
                yield return deeper;
            }
        }
    }

    /// <summary>F21b: opens the right-click menu from the keyboard (the tray's "Robot options").</summary>
    public void OpenMenu()
    {
        Menu.PlacementTarget = Robot;
        Menu.IsOpen = true;
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (e.Key == Key.Escape && Menu.IsOpen)
        {
            Menu.IsOpen = false;
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && Asking)
        {
            // Closes the bubble without answering; the alert stays in the Watch panel.
            HideNotice();
            e.Handled = true;
        }

        base.OnPreviewKeyDown(e);
    }

    private void OnOpen(object sender, RoutedEventArgs e) => _open();

    private void OnHideHour(object sender, RoutedEventArgs e) => _model.Watch.HideRobot(TimeSpan.FromHours(1));

    private void OnHideTomorrow(object sender, RoutedEventArgs e) => _model.Watch.HideRobotUntilTomorrow();

    private void OnSettings(object sender, RoutedEventArgs e)
    {
        _model.Watch.IsOpen = true;
        _open();
    }

    private void OnTurnOff(object sender, RoutedEventArgs e) => _model.Watch.RobotOnDesktop = false;
}
