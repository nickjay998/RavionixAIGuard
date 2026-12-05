using System.Runtime;
using System.Windows;
using Ravionix.AIGuard.Core;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Desktop.Watch;
using Ravionix.AIGuard.Native;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// Starts the report window with the real services. F10: with Watch on, closing the window keeps AI Guard in the
/// notification area (said once, the first time); Quit in its menu ends it. Started by Windows at sign-in, it starts
/// there without the window and scans quietly, so Watch has something to compare with. F10.1: one AI Guard per
/// session (a second launch brings this window forward and exits), and it is never left running unseen: turning
/// Watch off while the window is hidden brings the window back, since the notification-area icon goes with Watch.
/// F11: less safe actions ask Windows Hello first (Quit while watching too); the undo list and Watch's choices are
/// signed; a heartbeat every minute lets the next start say when Watch was stopped without the user closing it; and
/// "Start with Windows" changed outside AI Guard is reported.
/// </summary>
#pragma warning disable CA1001 // An Application is never disposed; the tray and Watch are disposed in Quit and OnExit.
public partial class App : Application
#pragma warning restore CA1001
{
    private SingleInstance? _instance;
    private TrayIcon? _tray;
    private WatchController? _watch;
    private LiveModeServer? _liveMode;
    private readonly Core.Watch.LiveModeAskPolicy _askPolicy = new();
    private MainWindow? _window;
    private Protection.Heartbeat? _heartbeat;
    private System.Windows.Threading.DispatcherTimer? _beat;
    private WatchViewModel? _watchModel;
    private bool _quitting;
    private RobotWindow? _robot;
    private Window? _robotOwner;
    private System.Windows.Threading.DispatcherTimer? _robotClock;
    private System.Windows.Threading.DispatcherTimer _usbSettle = new();
    private Core.Watch.LiveModeTracker _tracker = new();
    private Func<string, (string Short, string Full)> _folder = f => (f, f);

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _instance = new SingleInstance();
        if (!_instance.IsFirst)
        {
            _instance.SignalFirst();
            _instance.Dispose();
            _instance = null;
            Shutdown();
            return;
        }

        // The Fluent theme has to be in place before the window's styles are loaded, as they are based on it.
#pragma warning disable WPF0001 // ThemeMode is marked experimental; the Fluent theme is the base the owner chose for F6.
        ThemeMode = SystemParameters.HighContrast ? ThemeMode.None : ThemeMode.Dark;
#pragma warning restore WPF0001

        // F16: AI Guard checks its own files first, before the terms and before anything is read, watched or written.
        // A changed, damaged or foreign copy says so and ends.
        var selfCheck = await AIGuard.Protection.SelfCheck.RunAsync(new AIGuard.Protection.WindowsPackageFacts(), AIGuard.Protection.ExpectedPackage.FamilyNames);
        if (!selfCheck.MayRun)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            new ChangedAppWindow(selfCheck).ShowDialog();
            _instance.Dispose();
            _instance = null;
            Shutdown();
            return;
        }

        var scanner = new ThisPcScanService();
        var reader = new SafeFileReader(new NeverReadPolicy(scanner.Environment), ReadLimits.Default);
        var folder = System.IO.Path.Combine(scanner.Environment.LocalAppData, "RavionixAIGuard");

        // F15: the first-run terms come before anything is read, watched or scanned. Not agreed: the app ends.
        var agreement = new Agreement.AgreementStore(System.IO.Path.Combine(folder, Agreement.AgreementStore.FileName), reader);
        if (!AgreeFirst(new AgreementViewModel(agreement, TimeProvider.System)))
        {
            _instance.Dispose();
            _instance = null;
            Shutdown();
            return;
        }

        var window = new MainWindow();
        _window = window;
        MainWindow = window;

        // F21b: the robot and its hidden owner are windows too; the app still ends with its main window, as before.
        ShutdownMode = ShutdownMode.OnMainWindowClose;
        var signer = new Protection.Signer(new Protection.DpapiIntegrityKey(folder), reader);
        var check = new Protection.WindowsHelloCheck(
            () => new System.Windows.Interop.WindowInteropHelper(window).EnsureHandle(),
            reason => new TypedConfirmDialog(reason) { Owner = window.IsVisible ? window : null }.ShowDialog() == true);
        var startup = await PackagedStartupTask.FindAsync();
        var store = new WatchSettingsStore(System.IO.Path.Combine(folder, WatchSettingsStore.FileName), reader, signer);
        var watch = new WatchViewModel(store, TimeProvider.System, startup, check);
        _watchModel = watch;
        var model = new MainViewModel(
            scanner, new WindowsClipboard(), new SaveDialog(window), new ReportFileWriter(), new ExplorerLocationOpener(), TimeProvider.System,
            new SettingsFixService(scanner.Environment, TimeProvider.System, signer), new DialogConfirm(window), watch, new FolderDialog(window), new WindowsPowerSource());
        window.DataContext = model;
        model.Protection.SelfCheck = selfCheck;
        model.Protection.Hardening = Program.Hardening;

        // F11: was Watch stopped without the user closing it? Then the heartbeat, every minute while running.
        _heartbeat = new Protection.Heartbeat(System.IO.Path.Combine(folder, Protection.Heartbeat.FileName), signer, reader);
        var (stoppedAt, beatChanged) = _heartbeat.Last();
        if (stoppedAt is { } at && !beatChanged)
        {
            model.Protection.ShowStopped(at);
        }

        if (startup is not null && startup.Enabled != store.Load().StartWithWindows)
        {
            model.Protection.ShowStartupChanged(store.Load().StartWithWindows);
        }

        _heartbeat.Beat(watch.On, TimeProvider.System.GetUtcNow());
        _beat = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromMinutes(1) };
        _beat.Tick += (_, _) =>
        {
            _heartbeat.Beat(watch.On, TimeProvider.System.GetUtcNow());

            // F28: scheduled scans run only here, inside the running app: no Windows task, no wake timer.
            watch.RefreshSchedule();
            _ = ScheduledScanAsync(window);
            if (startup is not null && startup.Enabled != store.Load().StartWithWindows)
            {
                model.Protection.ShowStartupChanged(store.Load().StartWithWindows);
            }
        };
        _beat.Start();
        SessionEnding += (_, _) => _heartbeat.Stopped(TimeProvider.System.GetUtcNow());
        _ = model.Protection.RefreshAsync();

        _tray = new TrayIcon(
            open: ShowWindow,
            scan: () =>
            {
                // First, so Cancel can be reached if a quiet scan is already running.
                ShowWindow();
                model.ScanNowCommand.Execute(null);
            },
            pause: () => _ = watch.PauseAsync(TimeSpan.FromHours(1)),
            toggleWatch: () =>
            {
                if (watch.On)
                {
                    _ = watch.TurnOffAsync();
                }
                else
                {
                    watch.On = true;
                }
            },
            quit: () => _ = QuitAsync(),
            watching: () => watch.On,
            paused: () => watch.IsPaused,
            toggleRobot: () =>
            {
                if (watch.RobotShowing)
                {
                    watch.HideRobot(TimeSpan.FromHours(1));
                }
                else
                {
                    watch.ShowRobotNow();
                }
            },
            robotShowing: () => watch.RobotShowing,
            answerRobot: () => _robot?.FocusAnswers(),
            robotAsking: () => _robot?.Asking == true);
        var notifier = new WindowsAlertNotifier(_tray);

        _tray.Visible = watch.On;
        watch.Changed += (_, _) =>
        {
            _heartbeat.Beat(watch.On, TimeProvider.System.GetUtcNow());
            _tray.Visible = watch.On;
            if (!watch.On && !window.IsVisible)
            {
                // Without Watch there is no icon in the notification area: the window must not stay hidden.
                ShowWindow();
            }
        };
        _instance.OnSecondLaunch(() => Dispatcher.BeginInvoke(ShowWindow));
        model.WindowRequested += (_, _) => ShowWindow();

        // F19: the terms read again: the same text, read-only; nothing is written and consent is not withdrawn.
        model.TermsRequested += (_, _) => new AgreementWindow(AgreementViewModel.ForReading(agreement, TimeProvider.System))
        {
            Owner = window,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
        }.ShowDialog();
        CloseToTray.Attach(window, () => !_quitting && watch.On, () => OnHiddenToTray(watch, notifier));

        // F21b: the desktop robot, owned by a hidden window (no taskbar button, not in Alt-Tab). A hide time that ends
        // brings it back by itself, silently; alerts while it was hidden went to Windows notifications and History.
        _robotOwner = new Window { Width = 0, Height = 0, Left = -32000, Top = -32000, WindowStyle = WindowStyle.None, ShowInTaskbar = false, ShowActivated = false };
        _robotOwner.Show();
        _robotOwner.Hide();
        _robot = new RobotWindow(model, _robotOwner, ShowWindow);
        _robot.Place();

        // F21c: Watch's alerts come from the robot while it is on screen (Windows' own sound, through SystemSounds),
        // and from Windows notifications while it is hidden or off.
        // F28: one tracker for the app's life, so the robot and the Protection page know every session in auto or bypass.
        var profile = scanner.Environment.UserProfile;
        _folder = f => (Robot.LiveFolders.Shortened(f, profile), Robot.LiveFolders.Full(f, profile));
        _tracker = new Core.Watch.LiveModeTracker(f => Robot.LiveFolders.Shortened(f, profile));
        var robotAlerts = new Robot.RobotAlerts(watch, _robot, () => System.Media.SystemSounds.Exclamation.Play(), _askPolicy.AskInSession,
            () => _tracker.Active(TimeProvider.System.GetUtcNow()), _folder);
        var service = new WatchService(scanner, new FileSystemFolderWatchFactory(), new ToolhelpProcessSnapshot(imagePaths: false), new CommandLineLaunchReader(), TimeProvider.System, () => watch.Choices);
        _watch = new WatchController(model, service, notifier, action => Dispatcher.BeginInvoke(action), TimeProvider.System, robotAlerts);
        WatchUsbDrives(window, model, watch, robotAlerts, notifier);

        // F27: Live mode watch, at start when it is on, and whenever it is turned on or off.
        var controller = _watch;
        scanner.LiveModeOn = watch.LiveMode != LiveModeWatch.Off;
        if (scanner.LiveModeOn)
        {
            StartLiveMode(model, watch, controller);
        }

        _askPolicy.AskFirst = watch.LiveMode == LiveModeWatch.AskFirst;

        // F27d: "Watch the lock" makes the scan report the mode lock no longer being in force; Watch alerts on it.
        scanner.ModeLockWatched = watch.ModeLockWatched;
        model.ModeLock.WatchChanged += (_, watched) => scanner.ModeLockWatched = watched;
        model.LiveModeChanged += (_, on) =>
        {
            // F27c: Tell me and Ask me first share one pipe; only on and off start or stop it.
            _askPolicy.AskFirst = watch.LiveMode == LiveModeWatch.AskFirst;
            scanner.LiveModeOn = on;
            if (on == (_liveMode is not null))
            {
                return;
            }

            _liveMode?.Dispose();
            _liveMode = null;
            model.LiveModeListening = false;
            model.Protection.LiveModeProblem = string.Empty;
            _tracker.Forget();
            ShowSessions(model, watch);
            if (on)
            {
                StartLiveMode(model, watch, controller);
            }
        };
        _robotClock = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _robotClock.Tick += (_, _) =>
        {
            watch.CheckRobotHidden();
            ShowSessions(model, watch);
        };
        _robotClock.Start();

        var quiet = watch.On && PackagedStartupTask.StartedAtSignIn();
        if (!quiet)
        {
            window.Show();
        }

        // Watch compares with the last scan, so with Watch on a scan runs at start.
        if (watch.On)
        {
            await model.ScanAtStartAsync();
            if (quiet)
            {
                Hidden(true);
            }
        }

        // F28: a scheduled scan missed while the PC was off or AI Guard wasn't running runs now, once.
        await ScheduledScanAsync(window);
    }

    /// <summary>
    /// F28: a scheduled scan if one is due. It shows the usual scan view only when the window is open and in front;
    /// otherwise it runs quietly (the robot looks busy), and with the window in the notification area its results are
    /// let go again afterwards, as on hiding. It waits while any dialog of this app is open.
    /// </summary>
    private async Task ScheduledScanAsync(MainWindow window)
    {
        if (window.DataContext is not MainViewModel model)
        {
            return;
        }

        await model.CheckScheduleAsync(window.IsVisible && window.IsActive, System.Windows.Interop.ComponentDispatcher.IsThreadModal);
        if (!window.IsVisible && model.LastResult is not null && !model.IsScanning)
        {
            Hidden(true);
        }
    }

    /// <summary>F28: the sessions in auto or bypass now, on the Protection page (from the tracker's memory only).</summary>
    private void ShowSessions(MainViewModel model, WatchViewModel watch) =>
        model.ShowLiveSessions(
            _liveMode is null ? [] : _tracker.Active(TimeProvider.System.GetUtcNow()),
            _folder,
            _askPolicy.AsksIn,
            watch.LiveMode == LiveModeWatch.TellMe ? _askPolicy.AskInSession : null);

    /// <summary>
    /// F15: shows the terms when this version hasn't been agreed to on this PC. The app must not end when this first
    /// window closes, so it shuts down only when told to until the main window is up.
    /// </summary>
    private bool AgreeFirst(AgreementViewModel agreement)
    {
        if (agreement.AlreadyAgreed)
        {
            return true;
        }

        var mode = ShutdownMode;
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var agreed = new AgreementWindow(agreement).ShowDialog() == true;
        ShutdownMode = mode;
        return agreed;
    }

    /// <summary>
    /// F25c2: "Offer to scan USB drives when they're plugged in". Windows' device-change message to the main window (it
    /// has a handle while hidden in the notification area) only starts a timer; 1.5 s after the last one, the drive list
    /// is read again off the window's thread and compared. Nothing in the message is read. The offer comes from the
    /// robot when it is on screen, else in the window when it is open, else as a Windows notification.
    /// </summary>
    private void WatchUsbDrives(MainWindow window, MainViewModel model, WatchViewModel watch, Robot.RobotAlerts robotAlerts, WindowsAlertNotifier notifier)
    {
        var offers = new UsbOffers(
            () => watch.Search.OfferUsb,
            () => model.IsScanning,
            (offer, answered) =>
            {
                if (robotAlerts.Showing)
                {
                    robotAlerts.Offer(offer, answered);
                }
                else if (window.IsVisible)
                {
                    model.ShowUsbOffer(offer, answered);
                }
                else
                {
                    notifier.Offer(offer, answered, action => Dispatcher.BeginInvoke(action));
                }
            },
            watch.LogAnswer,
            roots => _ = model.ScanDrivesAsync(roots));

        async Task ReadAsync(bool first)
        {
            var drives = await Task.Run(ScanEnvironment.CurrentDrives).ConfigureAwait(true);
            if (first)
            {
                offers.Start(drives);
            }
            else
            {
                offers.Check(drives);
            }
        }

        _ = ReadAsync(first: true);
        _usbSettle = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1.5) };
        _usbSettle.Tick += (_, _) =>
        {
            _usbSettle.Stop();
            _ = ReadAsync(first: false);
        };

        const int WmDeviceChange = 0x0219;
        var handle = new System.Windows.Interop.WindowInteropHelper(window).EnsureHandle();
        System.Windows.Interop.HwndSource.FromHwnd(handle)?.AddHook((IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled) =>
        {
            if (msg == WmDeviceChange)
            {
                // Many messages come for one drive: wait until they stop.
                _usbSettle.Stop();
                _usbSettle.Start();
            }

            return IntPtr.Zero;
        });

        // An offer held back during a scan is shown when it ends, if the drive is still there.
        model.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.IsScanning) && !model.IsScanning && offers.HasWaiting)
            {
                _ = ReadAsync(first: false);
            }
        };
    }

    /// <summary>
    /// F27: Live mode watch. The hook helper's messages arrive off the window's thread and are looked at on it: a session
    /// switching to auto or bypass is a Watch alert (the robot when it is on screen, else a Windows notification); one
    /// switching back is a line in History. If the connection can't be opened, the window says so.
    /// </summary>
    private void StartLiveMode(MainViewModel model, WatchViewModel watch, WatchController controller)
    {
        var tracker = _tracker;
        var policy = _askPolicy;
        _liveMode = new LiveModeServer(message =>
        {
            // Looked at on the window's thread; the answer to a PreToolUse ("ask" or nothing) is given here, at once.
            Dispatcher.BeginInvoke(() =>
            {
                var change = tracker.Observe(message, TimeProvider.System.GetUtcNow());
                if (change is not null)
                {
                    ShowSessions(model, watch);
                }

                if (change?.Alert is { } alert)
                {
                    controller.Present(alert);
                }
                else if (change?.Cleared is { } cleared)
                {
                    watch.LogAnswer(cleared);
                }
            });
            return policy.ShouldAsk(message);
        });
        if (_liveMode.Start(out var problem))
        {
            model.LiveModeListening = true;
        }
        else
        {
            model.Protection.LiveModeProblem = problem ?? string.Empty;
            _liveMode.Dispose();
            _liveMode = null;
            model.LiveModeListening = false;
        }
    }

    private void OnHiddenToTray(WatchViewModel watch, WindowsAlertNotifier notifier)
    {
        Hidden(true);
        if (!watch.TrayExplained)
        {
            notifier.Explain($"{Product.DisplayName} keeps watching", "It is in the notification area. Right-click its icon to open it or to quit.");
            watch.MarkTrayExplained();
        }
    }

    private void ShowWindow()
    {
        _robot?.HideNotice();
        if (_window is null)
        {
            return;
        }

        var wasHidden = !_window.IsVisible;
        _window.Show();
        if (wasHidden)
        {
            Hidden(false);
        }

        if (_window.WindowState == WindowState.Minimized)
        {
            _window.WindowState = WindowState.Normal;
        }

        _window.Activate();
    }

    /// <summary>
    /// F10.1: in the notification area the window lets its scan go (Watch keeps its own snapshot) and Watch looks for
    /// new processes every 10 s instead of 5; shown again, the settings are read again.
    /// </summary>
    private void Hidden(bool hidden)
    {
        _watch?.WindowHidden(hidden);
        if (_window?.DataContext is not MainViewModel model)
        {
            return;
        }

        if (hidden)
        {
            model.ReleaseForTray();
            Core.Memory.RuleCaches.Release();
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(2, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        }
        else
        {
            _ = model.RestoreFromTrayAsync();
        }
    }

    /// <summary>F11: quitting while Watch is on stops the watching, so the user confirms it's them first.</summary>
    private async Task QuitAsync()
    {
        if (_watchModel is { On: true } watch && !await watch.GateAsync("quit AI Guard while it is watching"))
        {
            return;
        }

        Quit();
    }

    private void Quit()
    {
        _quitting = true;
        _beat?.Stop();
        _robotClock?.Stop();
        _robot?.Close();
        _robotOwner?.Close();
        _heartbeat?.Stopped(TimeProvider.System.GetUtcNow());
        _watch?.Dispose();
        _liveMode?.Dispose();
        _tray?.Dispose();
        _window?.Close();
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _watch?.Dispose();
        _liveMode?.Dispose();
        _tray?.Dispose();
        _instance?.Dispose();
        base.OnExit(e);
    }
}
