using System.Windows;
using System.Windows.Media;
using Ravionix.AIGuard.Desktop;
using Ravionix.AIGuard.Desktop.Robot;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F21b: the desktop robot window. Borderless, transparent (clicks pass through every transparent pixel), topmost, never
/// takes focus, no taskbar button and owned by a hidden window (so not in Alt-Tab). Shown only while Watch is on and the
/// robot is on and not hidden, docked to its corner; its menu is named for screen readers. Frames are decoded per side
/// and mood only when shown.
/// </summary>
public sealed partial class WindowLayoutTests
{
    [Fact]
    public void TheDesktopRobotIsAToolLikeTransparentTopmostWindow()
    {
        var seen = OnSta(() =>
        {
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            var owner = new Window { Width = 0, Height = 0, Left = -32000, Top = -32000, WindowStyle = WindowStyle.None, ShowInTaskbar = false, ShowActivated = false };
            owner.Show();
            owner.Hide();
            var offScreen = new Rect(-32000, -32000, 1920, 1040);
            var robot = new RobotWindow(vm, owner, () => { }, () => offScreen);

            robot.Place();
            var hiddenWhileWatchOff = !robot.IsVisible;
            vm.Watch.On = true;
            robot.Place();
            var shown = robot.IsVisible;
            var at = (robot.Left, robot.Top, robot.Width, robot.Height);
            var expected = RobotPlacement.For(offScreen, RobotSize.Small, RobotSide.Right);
            var menu = robot.FindName("Menu") as System.Windows.Controls.ContextMenu;
            var names = menu!.Items.OfType<System.Windows.Controls.MenuItem>().Select(System.Windows.Automation.AutomationProperties.GetName).ToList();

            vm.Watch.HideRobot(TimeSpan.FromHours(1));
            var hiddenAfterHide = !robot.IsVisible;
            var flags = (robot.WindowStyle, robot.AllowsTransparency, robot.Topmost, robot.ShowInTaskbar, robot.ShowActivated, robot.Owner == owner,
                ((SolidColorBrush)robot.Background).Color.A);
            robot.Close();
            owner.Close();
            return (hiddenWhileWatchOff, shown, at, expected, names, hiddenAfterHide, flags);
        });

        seen.hiddenWhileWatchOff.ShouldBeTrue("only while Watch is on");
        seen.shown.ShouldBeTrue();
        (seen.at.Left, seen.at.Top, seen.at.Width, seen.at.Height).ShouldBe((seen.expected.X, seen.expected.Y, 170d, 160d));
        seen.flags.ShouldBe((WindowStyle.None, true, true, false, false, true, (byte)0));
        seen.names.ShouldBe(["Scan now", "Open AI Guard", "Hide the robot for 1 hour", "Hide the robot until tomorrow morning", "Open the robot settings", "Turn off the desktop robot"]);
        seen.hiddenAfterHide.ShouldBeTrue();
    }

    /// <summary>
    /// F21b (Advisor): with Watch on, closing the main window only hides it; the window is not closed (so with
    /// ShutdownMode.OnMainWindowClose the app keeps running) and the desktop robot stays. Quitting closes it, and Quit
    /// closes the robot and its owner before ending the app.
    /// </summary>
    [Fact]
    public void ClosingWithWatchOnHidesTheWindowAndKeepsTheRobot()
    {
        var seen = OnSta(() =>
        {
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.Watch.On = true;
            var owner = new Window { Width = 0, Height = 0, Left = -32000, Top = -32000, WindowStyle = WindowStyle.None, ShowInTaskbar = false, ShowActivated = false };
            owner.Show();
            owner.Hide();
            var robot = new RobotWindow(vm, owner, () => { }, () => new Rect(-32000, -32000, 1920, 1040));
            var main = OffScreen(vm, 1240, 780);
            robot.Place();
            var quitting = false;
            var hidden = 0;
            var closed = false;
            main.Closed += (_, _) => closed = true;
            Ravionix.AIGuard.Desktop.Watch.CloseToTray.Attach(main, () => !quitting && vm.Watch.On, () => hidden++);

            main.Close();
            var afterClose = (closed, main.IsVisible, hidden, robot.IsVisible);

            quitting = true;
            main.Close();
            robot.Close();
            owner.Close();
            return (afterClose, closedAfterQuit: closed);
        });

        seen.afterClose.ShouldBe((false, false, 1, true), "hidden to the tray, not closed; the robot stays");
        seen.closedAfterQuit.ShouldBeTrue();

        var app = File.ReadAllText(Architecture.Repo.At("src", "Ravionix.AIGuard.Desktop", "App.xaml.cs"));
        app.ShouldContain("ShutdownMode = ShutdownMode.OnMainWindowClose;");
        var quit = app[app.IndexOf("private void Quit()", StringComparison.Ordinal)..];
        quit.IndexOf("_robot?.Close();", StringComparison.Ordinal).ShouldBeLessThan(quit.IndexOf("Shutdown();", StringComparison.Ordinal), "Quit closes the robot before ending the app");
    }

    /// <summary>
    /// F21c: the bubble is a real, named element with named buttons and a polite live region; the window grows upwards for
    /// it (the robot stays in its corner) and back when it goes; "Colour only" shows no bubble, only the words on pointing.
    /// </summary>
    [Fact]
    public void TheBubbleIsReachableAndTheRobotStaysInItsCorner()
    {
        var seen = OnSta(() =>
        {
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            vm.Watch.On = true;
            var owner = new Window { Width = 0, Height = 0, Left = -32000, Top = -32000, WindowStyle = WindowStyle.None, ShowInTaskbar = false, ShowActivated = false };
            owner.Show();
            owner.Hide();
            var area = new Rect(-32000, -32000, 1920, 1040);
            var robot = new RobotWindow(vm, owner, () => { }, () => area);
            robot.Place();
            var before = (robot.Top + robot.Height, robot.Left + robot.Width);
            var alert = new Core.Watch.WatchAlert("Claude Code changed its permissions", "It can now run any command without asking you.", DateTimeOffset.UnixEpoch,
                [new Core.Watch.RiskRise("agent|ClaudeCode", "Claude Code changed its permissions", "It can now run any command without asking you.", Core.Views.AgentLevel.FullControl, null, null)]);
            var answers = new List<RobotAnswer>();

            robot.ShowNotice(RobotNotices.For(alert, RobotStyle.Ask, false, true)!, answers.Add);
            robot.UpdateLayout();
            var withBubble = (robot.Top + robot.Height, robot.Left + robot.Width, robot.Height);
            var (names, unnamed) = Reachable(robot);
            var live = System.Windows.Automation.AutomationProperties.GetLiveSetting((DependencyObject)robot.FindName("BubbleSpoken"));

            robot.HideNotice();
            var after = (robot.Top + robot.Height, robot.Height);
            robot.ShowNotice(RobotNotices.For(alert, RobotStyle.ColourOnly, false, true)!, answers.Add);
            var colourBubble = ((FrameworkElement)robot.FindName("Bubble")).Visibility;
            var tip = ((FrameworkElement)robot.FindName("Robot")).ToolTip;
            robot.Close();
            owner.Close();
            return (before, withBubble, names, unnamed, live, after, colourBubble, tip);
        });

        (seen.withBubble.Item1, seen.withBubble.Item2).ShouldBe(seen.before, "the robot stays flush with its corner");
        seen.withBubble.Item3.ShouldBe(160 + RobotWindow.BubbleRoom);
        seen.names.ShouldContain("Yes, keep it");
        seen.names.ShouldContain("No, undo it");
        seen.names.ShouldContain("Ignore");
        seen.names.ShouldContain(n => n.StartsWith("Claude Code changed its permissions. It can now run any command", StringComparison.Ordinal));
        seen.unnamed.ShouldBeEmpty();
        seen.live.ShouldBe(System.Windows.Automation.AutomationLiveSetting.Polite);
        seen.after.ShouldBe((seen.before.Item1, 160d));
        seen.colourBubble.ShouldBe(Visibility.Collapsed);
        seen.tip.ShouldBe("Claude Code changed its permissions. It can now run any command without asking you.");
    }

    /// <summary>
    /// F21c.1 (Advisor): the Ask bubble keeps its three buttons on one row, inside the card, and the card inside the window
    /// with a margin, at Small and Medium.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheBubbleKeepsItsButtonsOnOneRowAndInsideTheWindow(bool medium)
    {
        var seen = OnSta(() =>
        {
            var (robot, owner, vm) = Robot();
            vm.Watch.RobotMedium = medium;
            robot.Place();
            robot.ShowNotice(RobotNotices.For(AskAlert(), RobotStyle.Ask, false, true)!, _ => { });
            robot.UpdateLayout();
            var root = (FrameworkElement)robot.Content;
            var card = (FrameworkElement)robot.FindName("BubbleCard");
            var cardBox = card.TransformToAncestor(root).TransformBounds(new Rect(card.RenderSize));
            var buttons = Descendants(card).OfType<System.Windows.Controls.Button>()
                .Select(b => b.TransformToAncestor(card).TransformBounds(new Rect(b.RenderSize))).ToList();
            var width = root.ActualWidth;
            robot.Close();
            owner.Close();
            return (cardBox, buttons, width);
        });

        seen.buttons.Count.ShouldBe(3);
        seen.buttons.Select(b => Math.Round(b.Top)).Distinct().Count().ShouldBe(1, "one row");
        seen.buttons.Max(b => b.Right).ShouldBeLessThanOrEqualTo(seen.cardBox.Width - 10, "inside the card's padding");
        seen.cardBox.Left.ShouldBeGreaterThanOrEqualTo(4, "not clipped on the left");
        (seen.width - seen.cardBox.Right).ShouldBeGreaterThanOrEqualTo(4, "not clipped on the right");
        seen.cardBox.Top.ShouldBeGreaterThanOrEqualTo(4, "not clipped at the top");
    }

    /// <summary>
    /// F21c.1 (Advisor): "Answer the robot" puts the keyboard on the primary button; Tab cycles the bubble's buttons and
    /// stays in the bubble; Esc closes it without answering.
    /// </summary>
    [Fact]
    public void TheKeyboardStartsOnThePrimaryButtonAndEscClosesWithoutAnswering()
    {
        var seen = OnSta(() =>
        {
            var (robot, owner, _) = Robot();
            robot.Place();
            var answers = new List<RobotAnswer>();
            robot.ShowNotice(RobotNotices.For(AskAlert(), RobotStyle.Ask, false, true)!, answers.Add);
            robot.FocusAnswers();
            var order = new List<string?>();
            for (var i = 0; i < 4; i++)
            {
                order.Add((System.Windows.Input.Keyboard.FocusedElement as System.Windows.Controls.Button)?.Content as string);
                (System.Windows.Input.Keyboard.FocusedElement as UIElement)?.MoveFocus(new System.Windows.Input.TraversalRequest(System.Windows.Input.FocusNavigationDirection.Next));
            }

            var source = PresentationSource.FromVisual(robot)!;
            var esc = new System.Windows.Input.KeyEventArgs(System.Windows.Input.Keyboard.PrimaryDevice, source, 0, System.Windows.Input.Key.Escape)
            {
                RoutedEvent = System.Windows.Input.Keyboard.PreviewKeyDownEvent,
            };
            robot.RaiseEvent(esc);
            var asking = robot.Asking;
            robot.Close();
            owner.Close();
            return (order, asking, answers);
        });

        seen.order.ShouldBe(["No, undo it", "Ignore", "Yes, keep it", "No, undo it"], "starts on the safer choice and cycles within the bubble");
        seen.asking.ShouldBeFalse("Esc closes the bubble");
        seen.answers.ShouldBeEmpty("without answering: the alert stays in the Watch panel");
    }

    private (RobotWindow Robot, Window Owner, MainViewModel Model) Robot()
    {
        var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
        vm.Watch.On = true;
        var owner = new Window { Width = 0, Height = 0, Left = -32000, Top = -32000, WindowStyle = WindowStyle.None, ShowInTaskbar = false, ShowActivated = false };
        owner.Show();
        owner.Hide();
        return (new RobotWindow(vm, owner, () => { }, () => new Rect(-32000, -32000, 1920, 1040)), owner, vm);
    }

    private static Core.Watch.WatchAlert AskAlert() => new("Claude Code changed its permissions", "It can now run any command without asking you.", DateTimeOffset.UnixEpoch,
        [new Core.Watch.RiskRise("agent|ClaudeCode", "Claude Code changed its permissions", "It can now run any command without asking you.", Core.Views.AgentLevel.FullControl, null, null)]);

    [Fact]
    public void OnlyTheFramesInUseAreDecoded()
    {
        var (before, after) = OnSta(() =>
        {
            var view = new RobotView { Side = RobotSide.Right, Mood = RobotMood.Calm };
            var window = new Window { Content = view, Width = 200, Height = 200, Left = -32000, Top = -32000, ShowActivated = false, ShowInTaskbar = false };
            window.Show();
            var leftSleep = RobotView.IsDecoded(RobotSide.Left, RobotMood.Sleep);
            view.Side = RobotSide.Left;
            view.Mood = RobotMood.Sleep;
            var now = RobotView.IsDecoded(RobotSide.Left, RobotMood.Sleep);
            window.Close();
            return (leftSleep, now);
        });

        before.ShouldBeFalse("the left sleeping frames were never shown");
        after.ShouldBeTrue();
    }

    [Fact]
    public void TheRobotSettingsAreReachableByAScreenReader()
    {
        var (names, unnamed) = OnSta(() =>
        {
            var vm = new MainViewModel(new Scan(_tree), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System);
            var window = OffScreen(vm, 1240, 780);
            vm.SelectedTab = MainViewModel.ProtectionTab;
            window.UpdateLayout();
            var found = Reachable(window);
            window.Close();
            return found;
        });

        foreach (var name in new[] { "Show the robot in the app", "Show the robot on the desktop", "Robot size: small", "Robot size: medium", "Robot side: right edge", "Robot side: left edge" })
        {
            names.ShouldContain(name);
        }

        unnamed.ShouldBeEmpty();
    }
}
