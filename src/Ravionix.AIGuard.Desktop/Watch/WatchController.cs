using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>A button on a notification: what it does (details, fix, keep) and its words.</summary>
public sealed record AlertButton(string Action, string Label);

/// <summary>
/// Shows Watch mode's notifications. In the installed app these are Windows notifications with buttons; elsewhere a
/// notification-area balloon. A click comes back through <see cref="Activated"/> as (action, alert key), on any thread.
/// </summary>
public interface IAlertNotifier
{
    event EventHandler<AlertActivation>? Activated;

    void Show(WatchAlert alert, IReadOnlyList<AlertButton> buttons);

    /// <summary>A one-off line, such as the first time the window closes to the notification area.</summary>
    void Explain(string title, string text);
}

/// <summary>What was clicked on a notification.</summary>
public sealed record AlertActivation(string Action, string Key);

/// <summary>
/// F10: joins Watch mode to the window. Each finished scan restarts the service on what it read; turning Watch on
/// (with no scan yet) starts one; each alert goes to the Watch panel and to a notification, whose buttons open the
/// window's usual pages and previews. Nothing here applies a fix.
/// </summary>
public sealed class WatchController : IDisposable
{
    private readonly MainViewModel _window;
    private readonly WatchService _service;
    private readonly IAlertNotifier _notifier;
    private readonly Action<Action> _post;
    private readonly Robot.IRobotAlerts? _robot;
    private readonly ITimer _timer;
    private readonly Dictionary<string, WatchAlertViewModel> _shown = new(StringComparer.Ordinal);
    private int _ticks;

    /// <param name="robot">F21c: the desktop robot; while it is on screen it tells about alerts instead of a notification.</param>
    public WatchController(MainViewModel window, WatchService service, IAlertNotifier notifier, Action<Action> post, TimeProvider time, Robot.IRobotAlerts? robot = null)
    {
        _robot = robot;
        _window = window ?? throw new ArgumentNullException(nameof(window));
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _notifier = notifier ?? throw new ArgumentNullException(nameof(notifier));
        _post = post ?? throw new ArgumentNullException(nameof(post));
        ArgumentNullException.ThrowIfNull(time);

        window.ScanFinished += OnScanFinished;
        window.Watch.Changed += OnWatchChanged;
        service.Alerted += OnAlerted;
        notifier.Activated += OnActivated;
        _timer = time.CreateTimer(_ => Tick(), null, WatchService.TickEvery, WatchService.TickEvery);
    }

    /// <summary>The service's tick, and every 10 s the panel's status line.</summary>
    public void Tick()
    {
        _service.Tick();
        if (++_ticks % 20 == 1)
        {
            _post(ShowStatus);
        }
    }

    private void OnScanFinished(object? sender, MachineScanResult result)
    {
        if (_window.Watch.On)
        {
            // F28 review: a scan the user started replaces what is compared; any other is compared with it first.
            if (_window.ComparesWithWatch && _service.Running)
            {
                _service.Compare(result, i => _window.Watch.KeptFor(i.RuleId, i.Severity, Core.Risk.RiskEngine.KeepPlaces(i)) is not null);
            }
            else
            {
                _service.Start(result);
            }
        }

        ShowStatus();
    }

    private void OnWatchChanged(object? sender, EventArgs e)
    {
        if (!_window.Watch.On)
        {
            _service.Stop();
        }
        else if (!_service.Resume())
        {
            // Never started: from the window's scan when it has one, else a scan (or the window's scan read again).
            if (_window.LastResult is { } result)
            {
                _service.Start(result);
            }
            else
            {
                _ = _window.IsReleased ? _window.RestoreFromTrayAsync() : _window.ScanAsync();
            }
        }

        ShowStatus();
    }

    private void ShowStatus() =>
        _window.Watch.ShowStatus(_service.Targets.Folders.Count, _service.Targets.LeftOut, _service.LastCheck, _service.Unreadable);

    private void OnAlerted(object? sender, WatchAlert alert) => _post(() => Present(alert));

    /// <summary>The alert in the panel and as a notification, with buttons that only ever open the window.</summary>
    public void Present(WatchAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        var rise = alert.Main;
        var label = MainViewModel.FixLabelFor(rise);
        var details = new RelayCommand(() => _ = _window.OpenAlertAsync(rise, fix: false), () => true);
        var fix = label is null ? null : new RelayCommand(() => _ = _window.OpenAlertAsync(rise, fix: true), () => true);
        _shown[rise.Key] = _window.Watch.Add(alert, details, fix, label ?? string.Empty);

        IReadOnlyList<AlertButton> buttons = label switch
        {
            null => [new AlertButton("details", "See details")],
            "Remove" => [new AlertButton("fix", "Remove"), new AlertButton("keep", "Keep")],
            _ => [new AlertButton("details", "See details"), new AlertButton("fix", label)],
        };
        // F21c: one is enough. The robot when it is on screen; the Windows notification when it is hidden or off.
        if (_robot is { Showing: true } robot)
        {
            robot.Notify(alert, _shown[rise.Key]);
        }
        else
        {
            _notifier.Show(alert, buttons);
        }

        ShowStatus();
    }

    private void OnActivated(object? sender, AlertActivation activation) => _post(() =>
    {
        if (!_shown.TryGetValue(activation.Key, out var alert))
        {
            _window.Watch.IsOpen = true;
            _window.RequestWindow();
            return;
        }

        switch (activation.Action)
        {
            case "fix" when alert.FixCommand is not null:
                alert.FixCommand.Execute(null);
                break;
            case "keep":
                alert.KeepCommand.Execute(null);
                break;
            default:
                alert.SeeDetailsCommand.Execute(null);
                break;
        }
    });

    /// <summary>F10.1: the window went to the notification area or came back: slower process looks while hidden.</summary>
    public void WindowHidden(bool hidden) => _service.LaunchInterval = hidden ? WatchService.LaunchEveryHidden : WatchService.LaunchEvery;

    public void Dispose()
    {
        _timer.Dispose();
        _window.ScanFinished -= OnScanFinished;
        _window.Watch.Changed -= OnWatchChanged;
        _service.Alerted -= OnAlerted;
        _notifier.Activated -= OnActivated;
        _service.Dispose();
    }
}
