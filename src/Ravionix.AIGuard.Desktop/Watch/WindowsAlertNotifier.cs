using System.Security;
using Ravionix.AIGuard.Core.Watch;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F10: Watch mode's notifications. In the installed app (with its package identity, Windows 10 1809 or later): a
/// Windows notification with the alert's title, why and time, and its buttons. A click comes back to this running
/// app only (the in-process Activated event; no COM activator, nothing registered), and only opens the window.
/// Elsewhere the notification-area balloon. All text is the alert's masked text, escaped for the notification XML.
/// </summary>
public sealed class WindowsAlertNotifier : IAlertNotifier
{
    private readonly TrayIcon _tray;
    private readonly ToastNotifier? _toasts;
    private string? _lastBalloonKey;

    public WindowsAlertNotifier(TrayIcon tray)
    {
        _tray = tray ?? throw new ArgumentNullException(nameof(tray));
        _toasts = CreateToasts();
        _tray.BalloonClicked += (_, _) =>
        {
            // F25c2: a click on a USB offer's balloon is its Scan; otherwise it opens the alert, as before.
            if (Interlocked.Exchange(ref _balloonOffer, null) is { } offer)
            {
                offer(UsbAnswer.Scan);
                return;
            }

            Activated?.Invoke(this, new AlertActivation("details", _lastBalloonKey ?? string.Empty));
        };
    }

    private Action<UsbAnswer>? _balloonOffer;

    /// <summary>
    /// F25c2: a USB offer as a Windows notification with Scan and Not now (the installed app), or the notification-area
    /// balloon, whose click means Scan. Not a risk alert: Windows' default notification, no alert sound of ours. The
    /// answer comes back on the window's thread through <paramref name="onUi"/>.
    /// </summary>
    public void Offer(UsbOffer offer, Action<UsbAnswer> answered, Action<Action> onUi)
    {
        ArgumentNullException.ThrowIfNull(offer);
        ArgumentNullException.ThrowIfNull(answered);
        ArgumentNullException.ThrowIfNull(onUi);
        if (_toasts is null || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
        {
            _lastBalloonKey = null;
            _balloonOffer = offer.CanScan ? answer => onUi(() => answered(answer)) : null;
            _tray.ShowBalloon(offer.Title, offer.CanScan ? offer.Text + " Click here to scan." : offer.Text);
            return;
        }

        var actions = offer.CanScan
            ? "<action content=\"Scan\" arguments=\"action=usbscan\" activationType=\"foreground\"/><action content=\"Not now\" arguments=\"action=usbnotnow\" activationType=\"foreground\"/>"
            : "<action content=\"Got it\" arguments=\"action=usbgotit\" activationType=\"foreground\"/>";
        var xml = $"<toast><visual><binding template=\"ToastGeneric\"><text>{SecurityElement.Escape(offer.Title)}</text><text>{SecurityElement.Escape(offer.Text)}</text>"
            + $"</binding></visual><actions>{actions}</actions></toast>";
        var document = new XmlDocument();
        document.LoadXml(xml);
        var toast = new ToastNotification(document);
        toast.Activated += (_, args) =>
        {
            // Only the buttons answer; a click on the body (no arguments) is not taken as Scan.
            var answer = (args as ToastActivatedEventArgs)?.Arguments switch
            {
                "action=usbscan" => UsbAnswer.Scan,
                "action=usbnotnow" => UsbAnswer.NotNow,
                "action=usbgotit" => UsbAnswer.GotIt,
                _ => (UsbAnswer?)null,
            };
            if (answer is { } chosen)
            {
                onUi(() => answered(chosen));
            }
        };
        _toasts.Show(toast);
    }

    public event EventHandler<AlertActivation>? Activated;

    /// <summary>Whether this run shows Windows notifications (the installed app) rather than balloons.</summary>
    public bool UsesWindowsNotifications => _toasts is not null;

    public void Show(WatchAlert alert, IReadOnlyList<AlertButton> buttons)
    {
        ArgumentNullException.ThrowIfNull(alert);
        ArgumentNullException.ThrowIfNull(buttons);
        var when = alert.At.ToLocalTime().ToString("t", System.Globalization.CultureInfo.CurrentCulture);
        if (_toasts is null || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
        {
            _lastBalloonKey = alert.Main.Key;
            _balloonOffer = null;
            _tray.ShowBalloon(alert.Title, $"{alert.Why} ({when})");
            return;
        }

        var key = Uri.EscapeDataString(alert.Main.Key);
        var actions = string.Concat(buttons.Select(b =>
            $"<action content=\"{SecurityElement.Escape(b.Label)}\" arguments=\"{SecurityElement.Escape($"action={b.Action}&key={key}")}\" activationType=\"foreground\"/>"));
        var more = alert.More is null ? string.Empty : $"<text>{SecurityElement.Escape(alert.More)}</text>";
        var xml = $"<toast launch=\"{SecurityElement.Escape($"action=details&key={key}")}\"><visual><binding template=\"ToastGeneric\">"
            + $"<text>{SecurityElement.Escape(alert.Title)}</text><text>{SecurityElement.Escape($"{alert.Why} ({when})")}</text>{more}"
            + $"</binding></visual><actions>{actions}</actions></toast>";

        var document = new XmlDocument();
        document.LoadXml(xml);
        var toast = new ToastNotification(document);
        toast.Activated += (_, args) =>
        {
            if (args is ToastActivatedEventArgs activated && Parse(activated.Arguments) is { } activation)
            {
                Activated?.Invoke(this, activation);
            }
        };
        _toasts.Show(toast);
    }

    public void Explain(string title, string text)
    {
        if (_toasts is null || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
        {
            _lastBalloonKey = null;
            _balloonOffer = null;
            _tray.ShowBalloon(title, text);
            return;
        }

        var document = new XmlDocument();
        document.LoadXml($"<toast><visual><binding template=\"ToastGeneric\"><text>{SecurityElement.Escape(title)}</text><text>{SecurityElement.Escape(text)}</text></binding></visual></toast>");
        _toasts.Show(new ToastNotification(document));
    }

    /// <summary>"action=fix&amp;key=…" back into its parts; anything else is ignored.</summary>
    public static AlertActivation? Parse(string arguments)
    {
        string? action = null;
        string? key = null;
        foreach (var part in arguments.Split('&'))
        {
            if (part.StartsWith("action=", StringComparison.Ordinal))
            {
                action = part[7..];
            }
            else if (part.StartsWith("key=", StringComparison.Ordinal))
            {
                key = Uri.UnescapeDataString(part[4..]);
            }
        }

        return action is "details" or "fix" or "keep" && key is not null ? new AlertActivation(action, key) : null;
    }

    /// <summary>Windows notifications need the package identity; an unpackaged run has none and uses balloons.</summary>
    private static ToastNotifier? CreateToasts()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763) || !PackagedStartupTask.HasIdentity())
        {
            return null;
        }

        try
        {
            return ToastNotificationManager.CreateToastNotifier();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
