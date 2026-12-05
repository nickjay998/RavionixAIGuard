using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.Watch;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>Where Watch choices are kept. The real one is <see cref="WatchSettingsStore"/>; tests keep them in memory.</summary>
public interface IWatchSettings
{
    WatchSettings Load();

    /// <summary>False when nothing was written: the settings wouldn't fit, and the file is as it was.</summary>
    bool Save(WatchSettings settings);

    /// <summary>F28 review: how large these settings would be when saved. Those in memory take no room.</summary>
    long SizeOf(WatchSettings settings) => 0;
}

/// <summary>Watch choices in memory only, for tests and for a window without Watch.</summary>
public sealed class MemoryWatchSettings : IWatchSettings
{
    private WatchSettings _settings = WatchSettings.Default;

    public WatchSettings Load() => _settings;

    public bool Save(WatchSettings settings)
    {
        _settings = settings;
        return true;
    }
}

/// <summary>"Start with Windows" through the MSIX StartupTask (F10). Null outside the installed app.</summary>
public interface IStartupTask
{
    bool Enabled { get; }

    /// <summary>Turns it on or off; false when Windows, the user's Settings or a policy did not allow the change.</summary>
    Task<bool> TrySetAsync(bool enabled);
}

/// <summary>
/// F10: the Watch panel. Watch on or off, a pause for an hour, Start with Windows, the alerts so far with their
/// actions, the things not to mention again, and what Watch can't see. Every action here opens the window's usual
/// pages and previews; none of them changes a setting by itself. F11: everything here that makes AI Guard less
/// watchful (Watch off, a pause, Start with Windows off, "Don't tell me about this again", Keep) first asks the user to
/// confirm it's them (<see cref="GateAsync"/>); a "no" changes nothing and is listed as blocked.
/// </summary>
public sealed class WatchViewModel : INotifyPropertyChanged
{
    /// <summary>Alerts kept in the panel, newest first.</summary>
    public const int MaxAlerts = 20;

    private readonly IWatchSettings _store;
    private readonly TimeProvider _time;
    private readonly IStartupTask? _startup;
    private readonly IUserCheck _check;
    private AIGuard.Protection.ILicenseState _license = new AIGuard.Protection.BetaLicenseState();
    private WatchSettings _settings;
    private bool _isOpen;
    private string _statusText = string.Empty;
    private int _folders;
    private IReadOnlyList<string> _unreadable = [];

    public WatchViewModel(IWatchSettings store, TimeProvider time, IStartupTask? startup = null, IUserCheck? check = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _startup = startup;
        _check = check ?? new NoUserCheck();
        _settings = store.Load();
        foreach (var answered in _settings.Answered.Reverse())
        {
            Answered.Add(Line(answered));
        }

        foreach (var blocked in _settings.Blocked.Reverse())
        {
            Blocked.Add(Line(blocked));
        }

        foreach (var muted in _settings.Muted)
        {
            Muted.Add(new MutedViewModel(muted, new RelayCommand(() => TellAgain(muted.Key), () => true)));
        }

        RefreshKeptLines();
        OpenCommand = new RelayCommand(() => IsOpen = true, () => true);
        CloseCommand = new RelayCommand(() => IsOpen = false, () => true);
        TurnOnCommand = new RelayCommand(() => On = true, () => true);
        PauseCommand = new RelayCommand(() => _ = PauseAsync(TimeSpan.FromHours(1)), () => On && !IsPaused);
        ResumeCommand = new RelayCommand(Resume, () => IsPaused);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Raised when Watch is turned on or off, or paused or resumed.</summary>
    public event EventHandler? Changed;

    public WatchChoices Choices => _settings.Choices;

    /// <summary>F11: the identity check this panel uses, shared with the window's other less safe actions.</summary>
    public IUserCheck Check => _check;

    public bool On
    {
        get => _settings.On;
        set
        {
            if (_settings.On == value)
            {
                return;
            }

            if (value)
            {
                // F23 gate: asked each time Watch is started.
                if (!License.Allows(AIGuard.Protection.Feature.WatchStart))
                {
                    LicenseNote = MainViewModel.NeedsPro("Watch");
                    Raise(nameof(On), nameof(LicenseNote));
                    return;
                }

                SetOn(true);
                return;
            }

            // Off is less safe: only after the user confirms. Until then the switch shows on.
            Raise(nameof(On));
            _ = TurnOffAsync();
        }
    }

    /// <summary>Turns Watch off after the user confirms it's them; true when it is off.</summary>
    public async Task<bool> TurnOffAsync()
    {
        if (!_settings.On)
        {
            return true;
        }

        if (!await GateAsync("turn Watch off"))
        {
            return false;
        }

        SetOn(false);
        return true;
    }

    private void SetOn(bool value)
    {
        Update(_settings with { On = value, PausedUntil = value ? _settings.PausedUntil : null });
        Raise(nameof(On), nameof(Off), nameof(IsPaused), nameof(PauseText), nameof(WatchText), nameof(GuardLine), nameof(RobotShowing));
        ((RelayCommand)PauseCommand).Refresh();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// F11: asks the user to confirm it's them before something that makes AI Guard less watchful ("Confirm it's you to
    /// turn Watch off"). A "no", a cancel or a failure changes nothing and is listed as "Blocked: not confirmed".
    /// </summary>
    public async Task<bool> GateAsync(string what)
    {
        ArgumentNullException.ThrowIfNull(what);
        // Masked here, so no check (Windows Hello, the typed word, a test's fake) is ever given a secret.
        CheckOutcome outcome;
        _asking++;
        try
        {
            outcome = await _check.ConfirmAsync(Core.Views.PermissionText.Mask($"Confirm it's you to {what}", out _));
        }
        finally
        {
            _asking--;
        }

        if (outcome != CheckOutcome.NotConfirmed)
        {
            return true;
        }

        var item = new BlockedItem(_time.GetUtcNow(), Core.Views.PermissionText.Mask($"Blocked: not confirmed: {what}", out _));
        Update(_settings with { Blocked = [.. _settings.Blocked, item] });
        Blocked.Insert(0, Line(item));
        Raise(nameof(HasBlocked));
        return false;
    }

    private int _asking;

    /// <summary>F28 review: Windows Hello or the typed word is waiting for the user (a scheduled scan waits too).</summary>
    public bool IsAsking => _asking > 0;

    /// <summary>F11: less safe actions that were blocked, newest first, for History.</summary>
    public ObservableCollection<BlockedLine> Blocked { get; } = [];

    /// <summary>F21c: alerts answered from the robot's bubble ("Got it: …", "Kept: …"), newest first, for History.</summary>
    public ObservableCollection<BlockedLine> Answered { get; } = [];

    public bool HasAnswered => Answered.Count > 0;

    /// <summary>F21c: logs an answer from the robot's bubble in History (masked, kept with Watch's signed choices).</summary>
    public void LogAnswer(string what)
    {
        ArgumentNullException.ThrowIfNull(what);
        var item = new BlockedItem(_time.GetUtcNow(), Core.Views.PermissionText.Mask(what, out _));
        Update(_settings with { Answered = [.. _settings.Answered, item] });
        Answered.Insert(0, Line(item));
        Raise(nameof(HasAnswered));
    }

    /// <summary>F21c: the robot's bubble was answered: the alert stays listed, and no longer turns the robot red.</summary>
    public void Acknowledge(WatchAlertViewModel alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        alert.Acknowledged = true;
        Raise(nameof(HasSeriousAlert));
    }

    /// <summary>F21c: a serious alert (full control or a lot of freedom) not yet answered: the robot is red.</summary>
    public bool HasSeriousAlert => Alerts.Any(a => a.Tier == Robot.AlertTier.Serious && !a.Acknowledged);

    /// <summary>F21c: "Robot style" radio buttons.</summary>
    public bool RobotAsk
    {
        get => _settings.RobotStyle == Robot.RobotStyle.Ask;
        set => SetStyle(value, Robot.RobotStyle.Ask);
    }

    public bool RobotTell
    {
        get => _settings.RobotStyle == Robot.RobotStyle.Tell;
        set => SetStyle(value, Robot.RobotStyle.Tell);
    }

    public bool RobotColourOnly
    {
        get => _settings.RobotStyle == Robot.RobotStyle.ColourOnly;
        set => SetStyle(value, Robot.RobotStyle.ColourOnly);
    }

    public Robot.RobotStyle RobotStyle => _settings.RobotStyle;

    /// <summary>F27: Live mode watch for Claude Code (turned on and off through the Fix flow in F27b).</summary>
    public LiveModeWatch LiveMode => _settings.LiveMode;

    /// <summary>F27b: saved once the hook was added or removed; the caller has asked for Windows Hello where needed.</summary>
    /// <returns>False when the settings file couldn't take it, which <see cref="SaveRefused"/> says.</returns>
    public bool SaveLiveMode(LiveModeWatch mode) => Update(_settings with { LiveMode = mode });

    /// <summary>F27d: "Watch the lock"; the caller has asked for Windows Hello before turning it off.</summary>
    public bool ModeLockWatched => _settings.ModeLockWatched;

    public void SaveModeLockWatched(bool watched) => Update(_settings with { ModeLockWatched = watched });

    /// <summary>F21c: "Play a sound when it turns red".</summary>
    public bool RobotSound
    {
        get => _settings.RobotSound;
        set => SetRobot(_settings with { RobotSound = value });
    }

    private void SetStyle(bool chosen, Robot.RobotStyle style)
    {
        if (chosen)
        {
            SetRobot(_settings with { RobotStyle = style });
            Raise(nameof(RobotAsk), nameof(RobotTell), nameof(RobotColourOnly), nameof(RobotStyle), nameof(RobotSound));
        }
    }

    private BlockedLine Line(BlockedItem item) => new(item.What, $"{item.At.ToOffset(_time.LocalTimeZone.GetUtcOffset(item.At)).ToString("g", CultureInfo.CurrentCulture)} · {item.What}");

    public bool HasBlocked => Blocked.Count > 0;

    /// <summary>F11: when the choices file was changed outside the app, or null.</summary>
    public DateTimeOffset? ChangedOutsideAt => _settings.ChangedOutsideAt;

    /// <summary>"Watch: on" in the status bar.</summary>
    public string WatchText => !On ? "Watch: off" : IsPaused ? "Watch: paused" : "Watch: on";

    public bool IsPaused => On && _settings.PausedUntil is { } until && until > _time.GetUtcNow();

    public string PauseText => IsPaused ? $"Paused until {LocalTime(_settings.PausedUntil!.Value)}." : string.Empty;

    public bool IsOpen
    {
        get => _isOpen;
        set => Set(ref _isOpen, value);
    }

    /// <summary>"Watching 412 folders. Last check at 12:41 PM."</summary>
    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    /// <summary>Whether this is the installed app, where Windows' own Startup apps list controls the start-up task.</summary>
    public bool CanStartWithWindows => _startup is not null;

    public string StartupNote => CanStartWithWindows
        ? "Off unless you turn it on. Windows' Startup apps page shows it too."
        : "Available in the installed app.";

    public bool StartWithWindows
    {
        get => _startup?.Enabled ?? false;
        set
        {
            if (_startup is null || _startup.Enabled == value)
            {
                return;
            }

            _ = SetStartupAsync(value);
        }
    }

    private async Task SetStartupAsync(bool value)
    {
        if (!value && !await GateAsync("stop AI Guard starting with Windows"))
        {
            Raise(nameof(StartWithWindows));
            return;
        }

        if (_startup is not null && await _startup.TrySetAsync(value))
        {
            Update(_settings with { StartWithWindows = value });
        }

        Raise(nameof(StartWithWindows));
    }

    public ObservableCollection<WatchAlertViewModel> Alerts { get; } = [];

    public bool HasAlerts => Alerts.Count > 0;

    public bool NoAlerts => Alerts.Count == 0;

    public ObservableCollection<MutedViewModel> Muted { get; } = [];

    public bool HasMuted => Muted.Count > 0;

    /// <summary>What Watch mode can't see, always shown with the panel.</summary>
    public IReadOnlyList<string> CannotSee => [
        "A command you allow with \"Yes, this time only\": it is never written to a file, so there is nothing to watch.",
        "Switching mode with Shift+Tab inside a running session: that stays inside the agent, not in its settings.",
        "Agents that were already running when Watch was turned on: only the ones started after that are checked.",
        "New project folders: they are watched from the next full scan, which finds them.",
        .. _unreadable.Select(name => $"Couldn't read how {name} was started, so its launch flags are not checked."),
    ];

    public ICommand OpenCommand { get; }

    public ICommand CloseCommand { get; }

    /// <summary>F14: Watch is off, for the operator's "Turn on".</summary>
    public bool Off => !On;

    /// <summary>F14: "Turn on" under the operator when Watch is off. Turning on is safer, so it never asks.</summary>
    public ICommand TurnOnCommand { get; }

    /// <summary>F14: the operator's line: "Watching 424 folders" while Watch is on.</summary>
    public string GuardLine => !On ? "Watch is off" : IsPaused ? "Watch is paused" : _folders > 0 ? $"Watching {_folders} folders" : "Watching";

    public ICommand PauseCommand { get; }

    public ICommand ResumeCommand { get; }

    public bool TrayExplained => _settings.TrayExplained;

    public void MarkTrayExplained() => Update(_settings with { TrayExplained = true });

    /// <summary>F21: the robot companion in the left menu; off shows a plain shield. Kept with Watch's choices.</summary>
    public bool ShowRobotInApp
    {
        get => _settings.ShowRobotInApp;
        set
        {
            if (value != _settings.ShowRobotInApp)
            {
                Update(_settings with { ShowRobotInApp = value });
                Raise(nameof(ShowRobotInApp), nameof(HideRobotInApp));
            }
        }
    }

    public bool HideRobotInApp => !ShowRobotInApp;

    /// <summary>F21b: the desktop robot's choices changed, or its hide time ended; the app places or hides it again.</summary>
    public event EventHandler? RobotChanged;

    /// <summary>F21b: "Show the robot on the desktop" (while Watch is on). Off: alerts are Windows notifications.</summary>
    public bool RobotOnDesktop
    {
        get => _settings.RobotOnDesktop;
        set => SetRobot(_settings with { RobotOnDesktop = value, RobotHiddenUntil = value ? null : _settings.RobotHiddenUntil });
    }

    /// <summary>F21b: Medium rather than Small (two radio buttons bind to this and its opposite).</summary>
    public bool RobotMedium
    {
        get => _settings.RobotSize == Robot.RobotSize.Medium;
        set => SetRobot(_settings with { RobotSize = value ? Robot.RobotSize.Medium : Robot.RobotSize.Small });
    }

    public bool RobotSmall
    {
        get => !RobotMedium;
        set => RobotMedium = !value;
    }

    /// <summary>F21b: docked to the left edge rather than the right.</summary>
    public bool RobotOnLeft
    {
        get => _settings.RobotSide == Robot.RobotSide.Left;
        set => SetRobot(_settings with { RobotSide = value ? Robot.RobotSide.Left : Robot.RobotSide.Right });
    }

    public bool RobotOnRight
    {
        get => !RobotOnLeft;
        set => RobotOnLeft = !value;
    }

    public Robot.RobotSize RobotSize => _settings.RobotSize;

    public Robot.RobotSide RobotSide => _settings.RobotSide;

    public DateTimeOffset? RobotHiddenUntil => _settings.RobotHiddenUntil;

    /// <summary>
    /// F21b: whether the desktop robot is on screen now: Watch on, the robot turned on, and not hidden. When it isn't,
    /// Watch's alerts go to Windows notifications, so nothing is missed.
    /// </summary>
    /// <summary>F23: the licence Watch's gates ask (Watch's start; the robot's desktop alerts). The beta allows everything.</summary>
    public AIGuard.Protection.ILicenseState License
    {
        get => _license;
        set => _license = value ?? throw new ArgumentNullException(nameof(value));
    }

    /// <summary>F23: set when a gate said no, so the reason can be shown; empty otherwise.</summary>
    public string LicenseNote { get; private set; } = string.Empty;

    public bool RobotShowing => On && _settings.RobotOnDesktop && !(_settings.RobotHiddenUntil is { } until && _time.GetUtcNow() < until);

    /// <summary>F21b: "Hide for 1 hour" (or any length); it comes back by itself, silently.</summary>
    public void HideRobot(TimeSpan length) => SetRobot(_settings with { RobotHiddenUntil = _time.GetUtcNow() + length });

    /// <summary>F21b: "Hide until tomorrow": back at 8 in the morning.</summary>
    public void HideRobotUntilTomorrow() => SetRobot(_settings with { RobotHiddenUntil = Robot.RobotPlacement.Tomorrow(_time.GetUtcNow(), _time.LocalTimeZone) });

    /// <summary>F21b: the tray's "Show robot": on, and not hidden.</summary>
    public void ShowRobotNow() => SetRobot(_settings with { RobotOnDesktop = true, RobotHiddenUntil = null });

    /// <summary>F21b: the hide time has passed: clear it (no alert is replayed; they are in History) and show the robot again.</summary>
    public void CheckRobotHidden()
    {
        if (_settings.RobotHiddenUntil is { } until && _time.GetUtcNow() >= until)
        {
            SetRobot(_settings with { RobotHiddenUntil = null });
        }
    }

    private void SetRobot(WatchSettings settings)
    {
        if (settings == _settings)
        {
            return;
        }

        Update(settings);
        Raise(nameof(RobotOnDesktop), nameof(RobotMedium), nameof(RobotSmall), nameof(RobotOnLeft), nameof(RobotOnRight), nameof(RobotSize), nameof(RobotSide), nameof(RobotHiddenUntil), nameof(RobotShowing));
        RobotChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Pauses watching after the user confirms it's them; true when paused.</summary>
    public async Task<bool> PauseAsync(TimeSpan length)
    {
        if (!On || !await GateAsync($"pause watching for {(length == TimeSpan.FromHours(1) ? "1 hour" : $"{length.TotalMinutes:F0} minutes")}"))
        {
            return false;
        }

        if (!Update(_settings with { PausedUntil = _time.GetUtcNow() + length }))
        {
            return false;
        }

        PausedOrResumed();
        return true;
    }

    public void Resume()
    {
        if (Update(_settings with { PausedUntil = null }))
        {
            PausedOrResumed();
        }
    }

    /// <summary>The status line under the switch, from the running service.</summary>
    public void ShowStatus(int folders, int leftOut, DateTimeOffset? lastCheck, IReadOnlyList<string> unreadable)
    {
        var last = lastCheck is { } at ? $" Last check at {LocalTime(at)}." : string.Empty;
        var more = leftOut > 0 ? $" {leftOut} more folders are not watched." : string.Empty;
        StatusText = On ? $"Watching {folders} folders.{last}{more}" : "Watch is off. AI Guard only checks when you scan.";
        _folders = folders;
        Raise(nameof(GuardLine));
        if (!unreadable.SequenceEqual(_unreadable))
        {
            _unreadable = unreadable;
            Raise(nameof(CannotSee));
        }
    }

    /// <summary>An alert from the service, with what its buttons do. Newest first; the oldest drops off past <see cref="MaxAlerts"/>.</summary>
    public WatchAlertViewModel Add(WatchAlert alert, ICommand seeDetails, ICommand? fix, string fixLabel)
    {
        ArgumentNullException.ThrowIfNull(alert);
        WatchAlertViewModel? added = null;
        added = new WatchAlertViewModel(alert, LocalTime(alert.At), seeDetails, fix, fixLabel,
            new RelayCommand(() => _ = MuteAsync(alert.Main), () => true),
            new RelayCommand(() => _ = KeepAsync(added!), () => true));
        Alerts.Insert(0, added);
        Raise(nameof(HasSeriousAlert));
        while (Alerts.Count > MaxAlerts)
        {
            Alerts.RemoveAt(Alerts.Count - 1);
        }

        Raise(nameof(HasAlerts), nameof(NoAlerts), nameof(HasSeriousAlert));
        return added;
    }

    /// <summary>"Keep": the user keeps the change the alert is about, after confirming it's them; the alert leaves the list.</summary>
    public async Task<bool> KeepAsync(WatchAlertViewModel alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (!await GateAsync($"keep \"{alert.Title}\""))
        {
            return false;
        }

        Alerts.Remove(alert);
        Raise(nameof(HasAlerts), nameof(NoAlerts), nameof(HasSeriousAlert));
        return true;
    }

    /// <summary>"Don't tell me about this again", for the thing an alert is about, after the user confirms it's them.</summary>
    public async Task<bool> MuteAsync(RiskRise rise)
    {
        ArgumentNullException.ThrowIfNull(rise);
        if (_settings.Muted.Any(m => m.Key == rise.Key))
        {
            return true;
        }

        if (!await GateAsync($"stop being told about \"{rise.Title}\""))
        {
            return false;
        }

        var item = new MutedItem(rise.Key, rise.Title);
        if (!Update(_settings with { Muted = [.. _settings.Muted, item] }))
        {
            return false;
        }

        Muted.Add(new MutedViewModel(item, new RelayCommand(() => TellAgain(item.Key), () => true)));
        foreach (var alert in Alerts.Where(a => a.Key == rise.Key).ToList())
        {
            Alerts.Remove(alert);
        }

        Raise(nameof(HasMuted), nameof(HasAlerts), nameof(NoAlerts), nameof(HasSeriousAlert));
        return true;
    }

    private void TellAgain(string key)
    {
        if (!Update(_settings with { Muted = [.. _settings.Muted.Where(m => m.Key != key)] }))
        {
            return;
        }

        foreach (var item in Muted.Where(m => m.Key == key).ToList())
        {
            Muted.Remove(item);
        }

        Raise(nameof(HasMuted));
    }

    private void PausedOrResumed()
    {
        Raise(nameof(IsPaused), nameof(PauseText), nameof(WatchText));
        ((RelayCommand)PauseCommand).Refresh();
        ((RelayCommand)ResumeCommand).Refresh();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>F28: "Scan on a schedule".</summary>
    public ScanSchedule Schedule => _settings.Schedule;

    /// <summary>F28: the schedule changed (its choices, or a run); the window says when the next scan is.</summary>
    public event EventHandler? ScheduleChanged;

    /// <summary>F28: saves a run or a starting point; no check, as it changes nothing the user chose.</summary>
    public void SaveScheduleRun(ScanSchedule schedule)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        Update(_settings with { Schedule = schedule });
        RaiseSchedule();
    }

    /// <summary>
    /// F28: a new choice for the schedule. Off, or every day to once a week, makes AI Guard less watchful, so the user
    /// confirms it's them first; a no leaves it as it was. True when saved.
    /// </summary>
    public async Task<bool> SetScheduleAsync(ScanSchedule next)
    {
        ArgumentNullException.ThrowIfNull(next);
        var current = _settings.Schedule;
        if (next == current)
        {
            return true;
        }

        if (current.IsNarrowedBy(next)
            && !await GateAsync(next.Every == ScheduleEvery.Off ? "turn scheduled scans off" : "scan once a week instead of every day"))
        {
            RaiseSchedule();
            return false;
        }

        // A new choice starts from now: moving the time to one already past today doesn't scan at once.
        if (!Update(_settings with { Schedule = next with { LastRun = _time.GetUtcNow() } }))
        {
            RaiseSchedule();
            return false;
        }

        RaiseSchedule();
        return true;
    }

    public bool ScheduleOff
    {
        get => Schedule.Every == ScheduleEvery.Off;
        set => SetEvery(value, ScheduleEvery.Off);
    }

    public bool ScheduleDaily
    {
        get => Schedule.Every == ScheduleEvery.Day;
        set => SetEvery(value, ScheduleEvery.Day);
    }

    public bool ScheduleWeekly
    {
        get => Schedule.Every == ScheduleEvery.Week;
        set => SetEvery(value, ScheduleEvery.Week);
    }

    public bool ScheduleOn => !ScheduleOff;

    /// <summary>The weekday choices, Monday first, in the user's language.</summary>
    public IReadOnlyList<ScheduleChoice<DayOfWeek>> ScheduleDays { get; } =
        [.. Enumerable.Range(1, 7).Select(i => (DayOfWeek)(i % 7)).Select(d => new ScheduleChoice<DayOfWeek>(d, CultureInfo.CurrentCulture.DateTimeFormat.GetDayName(d)))];

    public DayOfWeek ScheduleDay
    {
        get => Schedule.Day;
        set => _ = SetScheduleAsync(Schedule with { Day = value });
    }

    /// <summary>Every half hour of the day, in the user's clock format.</summary>
    public IReadOnlyList<ScheduleChoice<TimeOnly>> ScheduleTimes { get; } =
        [.. Enumerable.Range(0, 48).Select(i => new TimeOnly(i / 2, i % 2 * 30)).Select(t => new ScheduleChoice<TimeOnly>(t, t.ToString("t", CultureInfo.CurrentCulture)))];

    public TimeOnly ScheduleTime
    {
        get => Schedule.Time;
        set => _ = SetScheduleAsync(Schedule with { Time = value });
    }

    public bool ScheduleQuick
    {
        get => Schedule.Type == Core.Projects.ScanType.Quick;
        set
        {
            if (value)
            {
                _ = SetScheduleAsync(Schedule with { Type = Core.Projects.ScanType.Quick });
            }
        }
    }

    public bool ScheduleFull
    {
        get => Schedule.Type == Core.Projects.ScanType.Full;
        set
        {
            if (value)
            {
                _ = SetScheduleAsync(Schedule with { Type = Core.Projects.ScanType.Full });
            }
        }
    }

    private DateTimeOffset? _scheduleRetryAt;

    /// <summary>F28: set by the app while a skipped slot waits to be tried again.</summary>
    public DateTimeOffset? ScheduleRetryAt
    {
        get => _scheduleRetryAt;
        set
        {
            _scheduleRetryAt = value;
            RaiseSchedule();
        }
    }

    /// <summary>"Next scheduled scan: today 12:00 PM", in local time; "Scheduled scans are off." when off.</summary>
    public string NextScheduledText
    {
        get
        {
            var now = _time.GetUtcNow();
            var next = _scheduleRetryAt is { } retry && retry > now ? retry : SchedulePlanner.Next(Schedule, now, _time.LocalTimeZone);
            return next is { } at
                ? $"Next scheduled scan: {SchedulePlanner.When(at, now, _time.LocalTimeZone)} ({(Schedule.Type == Core.Projects.ScanType.Full ? "Full" : "Quick")})"
                : "Scheduled scans are off.";
        }
    }

    /// <summary>F28: asks for the next scan's text again (the app's minute timer, as "today" becomes "tomorrow").</summary>
    public void RefreshSchedule() => RaiseSchedule();

    private void SetEvery(bool chosen, ScheduleEvery every)
    {
        if (chosen && Schedule.Every != every)
        {
            _ = SetScheduleAsync(Schedule with { Every = every });
        }
    }

    private void RaiseSchedule()
    {
        Raise(nameof(Schedule), nameof(ScheduleOff), nameof(ScheduleDaily), nameof(ScheduleWeekly), nameof(ScheduleOn), nameof(ScheduleDay), nameof(ScheduleTime), nameof(ScheduleQuick), nameof(ScheduleFull), nameof(NextScheduledText));
        ScheduleChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>F28: findings kept on purpose, as saved.</summary>
    public IReadOnlyList<KeptItem> Kept => _settings.Kept;

    /// <summary>F28: the keeps for History, newest first: "Kept on purpose on Oct 29: …".</summary>
    public ObservableCollection<KeptLine> KeptLines { get; } = [];

    /// <summary>F28 review: a keep was stopped from History, whether or not a finding is listed for it.</summary>
    public event EventHandler? KeepStopped;

    public bool HasKept => KeptLines.Count > 0;

    /// <summary>
    /// F28 review: why this can't be kept, in the user's words, or null. A keep is always complete and existing keeps are
    /// never touched, so one that doesn't fit is refused here, before Windows Hello asks.
    /// </summary>
    public string? WhyNotKeep(KeptItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.Places.Count > WatchSettingsStore.MaxKeptPlaces)
        {
            return $"This is in {item.Places.Count:N0} places, more than one keep can remember ({WatchSettingsStore.MaxKeptPlaces}), so it still counts. Fix it instead.";
        }

        var others = _settings.Kept.Where(k => !SameKeep(k, item)).ToList();
        return others.Count >= WatchSettingsStore.MaxKept || others.Sum(k => k.Places.Count + k.Files.Count) + item.Places.Count + item.Files.Count > WatchSettingsStore.MaxKeptPrints
            || _store.SizeOf(_settings with { Kept = [.. others, item] }) > WatchSettingsStore.MaxBytesForKeeping
            ? "AI Guard can't remember any more kept findings, so this one still counts. Stop keeping some on History, or fix this one instead."
            : null;
    }

    /// <summary>
    /// F28: "Keep this, I know the risk": after the user confirms it's them, the finding is kept, tied to its evidence.
    /// True when kept.
    /// </summary>
    public async Task<bool> KeepAsync(KeptItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (WhyNotKeep(item) is not null || !await GateAsync($"keep \"{item.Title}\" on purpose"))
        {
            return false;
        }

        var saved = Update(_settings with { Kept = [.. _settings.Kept.Where(k => !SameKeep(k, item)), item with { Title = Core.Views.PermissionText.Mask(item.Title, out _) }] });
        RefreshKeptLines();
        return saved;
    }

    /// <summary>F28: "Stop keeping": it counts again. More watchful, so no check.</summary>
    public void StopKeeping(string ruleId, Core.Findings.Severity level, IReadOnlyList<string> places) =>
        PruneKeeps(k => k.Holds(ruleId, level, places));

    /// <summary>F28 review: lets go of keeps that ended, so they leave History and make room for new ones.</summary>
    public void PruneKeeps(Func<KeptItem, bool> ended)
    {
        ArgumentNullException.ThrowIfNull(ended);
        List<KeptItem> left = [.. _settings.Kept.Where(k => !ended(k))];
        if (left.Count != _settings.Kept.Count)
        {
            Update(_settings with { Kept = left });
            RefreshKeptLines();
        }
    }

    /// <summary>F28: the keep that holds for a finding of this rule, level and places, or null.</summary>
    public KeptItem? KeptFor(string ruleId, Core.Findings.Severity level, IReadOnlyList<string> places) =>
        _settings.Kept.LastOrDefault(k => k.Holds(ruleId, level, places));

    /// <summary>"Oct 29": the day something was kept, in local time.</summary>
    public string DayText(DateTimeOffset at) => at.ToOffset(_time.LocalTimeZone.GetUtcOffset(at)).ToString("MMM d", CultureInfo.CurrentCulture);

    /// <summary>The same finding, as the list knows it: its rule, file and title.</summary>
    private static bool SameKeep(KeptItem a, KeptItem b) =>
        a.RuleId == b.RuleId && string.Equals(a.Path, b.Path, StringComparison.OrdinalIgnoreCase) && a.Title == b.Title;

    /// <summary>F28 review: Stop keeping from History: any keep can always be removed, listed finding or not.</summary>
    private void StopKeeping(KeptItem item)
    {
        PruneKeeps(k => SameKeep(k, item));
        KeepStopped?.Invoke(this, EventArgs.Empty);
    }

    private void RefreshKeptLines()
    {
        KeptLines.Clear();
        foreach (var item in _settings.Kept.Reverse())
        {
            KeptLines.Add(new KeptLine(item.Title, $"Kept on purpose on {DayText(item.At)}: {item.Title}", new RelayCommand(() => StopKeeping(item), () => true)));
        }

        Raise(nameof(HasKept), nameof(Kept));
    }

    /// <summary>F25: "Where to search" and the scan type to offer, kept with the other settings so one save never undoes another.</summary>
    public SearchSettings Search => _settings.Search;

    public void SaveSearch(SearchSettings search) => Update(_settings with { Search = search });

    /// <summary>
    /// F28 review: said when a change was refused because the settings file couldn't hold it; empty after one that was
    /// saved. The change is not made, here or in the file.
    /// </summary>
    public string SaveRefused
    {
        get => _saveRefused;
        private set
        {
            // Raised every time something is refused, even in the same words: each is a change that wasn't made.
            var said = value.Length > 0 || _saveRefused.Length > 0;
            _saveRefused = value;
            if (said)
            {
                Raise(nameof(SaveRefused));
            }
        }
    }

    private string _saveRefused = string.Empty;

    private bool Update(WatchSettings settings)
    {
        if (!_store.Save(settings))
        {
            SaveRefused = "That change wasn't saved: AI Guard's settings file is full, and saving it could lose your other settings. Stop keeping some findings on History, then try again.";
            return false;
        }

        _settings = settings;
        SaveRefused = string.Empty;
        return true;
    }

    private string LocalTime(DateTimeOffset at) => at.ToOffset(_time.LocalTimeZone.GetUtcOffset(at)).ToString("t", CultureInfo.CurrentCulture);

    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return;
        }

        field = value;
        Raise(name!);
    }

    private void Raise(params string[] names)
    {
        foreach (var name in names)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}

/// <summary>One alert in the Watch panel: what went up, when, and what the user can do about it.</summary>
public sealed class WatchAlertViewModel(WatchAlert alert, string when, ICommand seeDetails, ICommand? fix, string fixLabel, ICommand mute, ICommand keep)
{
    /// <summary>F21c: how much the alert matters (serious turns the robot red).</summary>
    public Robot.AlertTier Tier { get; } = Robot.RobotNotices.TierOf(alert);

    /// <summary>F21c: answered from the robot's bubble; it stays listed but no longer turns the robot red.</summary>
    public bool Acknowledged { get; set; }

    public string Key { get; } = alert.Main.Key;

    public string Title { get; } = alert.Title;

    public string Why { get; } = alert.Why;

    public string More { get; } = alert.More ?? string.Empty;

    public bool HasMore => More.Length > 0;

    public string When { get; } = when;

    public ICommand SeeDetailsCommand { get; } = seeDetails;

    /// <summary>"Make it safer" or "Remove": always the usual preview first.</summary>
    public ICommand? FixCommand { get; } = fix;

    public bool HasFix => FixCommand is not null;

    public string FixLabel { get; } = fixLabel;

    public ICommand MuteCommand { get; } = mute;

    /// <summary>"Keep": the user knows and keeps the change; the alert leaves the list.</summary>
    public ICommand KeepCommand { get; } = keep;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Title}, at {When}. {Why}" + (HasMore ? $" {More}" : string.Empty);
}

/// <summary>A blocked action as History lists it: what, and the line with the local time.</summary>
public sealed record BlockedLine(string What, string Text)
{
    /// <summary>F18: a list row is read out by its words.</summary>
    public override string ToString() => Text;
}

/// <summary>F28 review: one keep on History: what, and Stop keeping.</summary>
public sealed record KeptLine(string What, string Text, ICommand StopCommand)
{
    /// <summary>F18: a list row is read out by its words.</summary>
    public override string ToString() => Text;
}

/// <summary>F28: one choice in a schedule list (a weekday or a time) with its words.</summary>
public sealed record ScheduleChoice<T>(T Value, string Text)
{
    /// <summary>F18: read out by its words.</summary>
    public override string ToString() => Text;
}

/// <summary>Something not to mention again, with "Tell me again".</summary>
public sealed class MutedViewModel(MutedItem item, ICommand tellAgain)
{
    public string Key { get; } = item.Key;

    public string Title { get; } = item.Title;

    public ICommand TellAgainCommand { get; } = tellAgain;
}
