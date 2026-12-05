using Ravionix.AIGuard.Core;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F10: AI Guard's icon in the notification area, the only place the app uses Windows Forms (approved 2026-10-20;
/// a test keeps every other file free of it). Its menu: Open, Scan now, Pause watching for 1 hour, Watch on/off, Quit.
/// Its balloon is the notification outside the installed app, where Windows notifications need the package identity.
/// Nothing Windows Forms leaves this file: the rest of the app sees actions and strings.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly System.Windows.Forms.NotifyIcon _icon;
    private readonly System.Drawing.Icon? _ownIcon;

    /// <summary>The RAVIONIX mark at the small-icon size, or null (then Windows' shield) if the resource is missing.</summary>
    private static System.Drawing.Icon? LoadAppIcon()
    {
        using var stream = typeof(TrayIcon).Assembly.GetManifestResourceStream("Ravionix.AIGuard.Desktop.app.ico");
        return stream is null ? null : new System.Drawing.Icon(stream, System.Windows.Forms.SystemInformation.SmallIconSize);
    }
    private readonly System.Windows.Forms.ToolStripMenuItem _watch;
    private readonly System.Windows.Forms.ToolStripMenuItem _pause;
    private readonly System.Windows.Forms.ToolStripMenuItem _robot;
    private readonly System.Windows.Forms.ToolStripMenuItem _answer;
    private readonly Func<bool> _robotShowing;
    private readonly Func<bool> _robotAsking;
    private readonly Func<bool> _watching;
    private readonly Func<bool> _paused;

    public TrayIcon(Action open, Action scan, Action pause, Action toggleWatch, Action quit, Func<bool> watching, Func<bool> paused, Action? toggleRobot = null, Func<bool>? robotShowing = null, Action? answerRobot = null, Func<bool>? robotAsking = null)
    {
        ArgumentNullException.ThrowIfNull(open);
        _robotShowing = robotShowing ?? (() => false);
        _robotAsking = robotAsking ?? (() => false);
        _watching = watching ?? throw new ArgumentNullException(nameof(watching));
        _paused = paused ?? throw new ArgumentNullException(nameof(paused));

        var menu = new System.Windows.Forms.ContextMenuStrip();
        // F21c.1: the keyboard way to the robot's bubble, only while it is asking.
        _answer = new System.Windows.Forms.ToolStripMenuItem("Answer the robot", null, (_, _) => answerRobot?.Invoke()) { Visible = false };
        menu.Items.Add(_answer);
        menu.Items.Add("Open", null, (_, _) => open());
        menu.Items.Add("Scan now", null, (_, _) => scan());
        _pause = new System.Windows.Forms.ToolStripMenuItem("Pause watching for 1 hour", null, (_, _) => pause());
        menu.Items.Add(_pause);
        _watch = new System.Windows.Forms.ToolStripMenuItem("Watch", null, (_, _) => toggleWatch()) { CheckOnClick = false };
        menu.Items.Add(_watch);

        // F21b: the keyboard way to the desktop robot: hide it for an hour, or bring it back.
        _robot = new System.Windows.Forms.ToolStripMenuItem("Hide robot", null, (_, _) => toggleRobot?.Invoke()) { Visible = toggleRobot is not null };
        menu.Items.Add(_robot);
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add("Quit", null, (_, _) => quit());
        menu.Opening += (_, _) => Refresh();

        _ownIcon = LoadAppIcon();
        _icon = new System.Windows.Forms.NotifyIcon
        {
            Icon = _ownIcon ?? System.Drawing.SystemIcons.Shield,
            Text = Product.DisplayName,
            ContextMenuStrip = menu,
        };
        _icon.DoubleClick += (_, _) => open();
        _icon.BalloonTipClicked += (_, _) => BalloonClicked?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>The last balloon was clicked.</summary>
    public event EventHandler? BalloonClicked;

    public bool Visible
    {
        get => _icon.Visible;
        set
        {
            Refresh();
            _icon.Visible = value;
        }
    }

    /// <summary>A notification-area balloon: a title and one or two lines, no buttons.</summary>
    public void ShowBalloon(string title, string text)
    {
        _icon.BalloonTipTitle = Clip(title, 63);
        _icon.BalloonTipText = Clip(text, 255);
        _icon.BalloonTipIcon = System.Windows.Forms.ToolTipIcon.Warning;
        _icon.ShowBalloonTip(10_000);
    }

    private void Refresh()
    {
        _robot.Text = _robotShowing() ? "Hide robot for 1 hour" : "Show robot";
        _answer.Visible = _robotAsking();
        _watch.Checked = _watching();
        _pause.Enabled = _watching() && !_paused();
        _icon.Text = Clip(_watching() ? $"{Product.DisplayName}: watching" : Product.DisplayName, 63);
    }

    private static string Clip(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.ContextMenuStrip?.Dispose();
        _icon.Dispose();
        _ownIcon?.Dispose();
    }
}
