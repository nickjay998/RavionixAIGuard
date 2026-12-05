using System.IO;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Watch;
using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// Watches one folder and calls back when a file that matters there changes (<paramref name="matters"/> gets the file's
/// name). The real one is a FileSystemWatcher.
/// </summary>
public interface IFolderWatchFactory
{
    IDisposable? Watch(string folder, Func<string, bool> matters, Action changed);
}

/// <summary>
/// F10 Watch mode, without any window: it keeps the folders the last scan read under watch, waits for two quiet
/// seconds after a change, reads only those folders' settings again (and the user-level ones), and compares. Every
/// 5 s it also looks for new agent processes and how they were started. Only risk going up becomes an alert, one per
/// check; risk going down just updates what it compares with. It never changes anything; alerts only open the window.
/// </summary>
public sealed class WatchService : IDisposable
{
    /// <summary>How often the timer looks at the debounce; checks run at most this often.</summary>
    public static readonly TimeSpan TickEvery = TimeSpan.FromMilliseconds(500);

    /// <summary>How often new processes are looked for while the window is open.</summary>
    public static readonly TimeSpan LaunchEvery = TimeSpan.FromSeconds(5);

    /// <summary>F10.1: how often while AI Guard is only in the notification area.</summary>
    public static readonly TimeSpan LaunchEveryHidden = TimeSpan.FromSeconds(10);

    private readonly IScanService _scanner;
    private readonly IFolderWatchFactory _folders;
    private readonly IProcessSnapshot _processes;
    private readonly ILaunchReader _launches;
    private readonly TimeProvider _time;
    private readonly Func<WatchChoices> _choices;
    private readonly ChangeDebouncer _debouncer = new(ChangeDebouncer.DefaultQuiet);
    private readonly LaunchTracker _tracker = new();
    private readonly List<IDisposable> _watches = [];
    private readonly object _gate = new();
    private readonly HashSet<string> _unreadable = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Names a settings file can appear under in a watched folder, whatever the last scan read there.</summary>
    private static readonly HashSet<string> SettingsNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".claude", "settings.json", "settings.local.json", ".mcp.json", ".vscode", "mcp.json", ".cursor", ".gemini", ".codex", "config.toml",

        // F27d: the mode lock's file and folders, and the managed settings file beside them.
        Core.ClaudeCode.ModeLock.FileName, "managed-settings.d", "managed-settings.json",
    };

    private RiskSnapshot _baseline = RiskSnapshot.Empty;
    private IReadOnlyDictionary<string, SnapshotRisk> _highs = new Dictionary<string, SnapshotRisk>(StringComparer.Ordinal);
    private DateTimeOffset _lastLaunchLook;
    private bool _checking;

    public WatchService(IScanService scanner, IFolderWatchFactory folders, IProcessSnapshot processes, ILaunchReader launches, TimeProvider time, Func<WatchChoices> choices)
    {
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _folders = folders ?? throw new ArgumentNullException(nameof(folders));
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        _launches = launches ?? throw new ArgumentNullException(nameof(launches));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _choices = choices ?? throw new ArgumentNullException(nameof(choices));
    }

    /// <summary>Raised on a worker thread with each alert. Its text is masked; it carries no way to change anything.</summary>
    public event EventHandler<WatchAlert>? Alerted;

    public bool Running { get; private set; }

    /// <summary>F10.1: how often new processes are looked for; slower while the window is hidden.</summary>
    public TimeSpan LaunchInterval { get; set; } = LaunchEvery;

    public WatchTargets Targets { get; private set; } = WatchTargets.Empty;

    public DateTimeOffset? LastCheck { get; private set; }

    /// <summary>Agents whose start-up flags could not be read, for the Watch panel's "can't see" list.</summary>
    public IReadOnlyList<string> Unreadable
    {
        get
        {
            lock (_gate)
            {
                return [.. _unreadable.Order(StringComparer.OrdinalIgnoreCase)];
            }
        }
    }

    /// <summary>
    /// Starts watching what this full scan read, comparing with it from now on. Called again after every full scan,
    /// which also refreshes the list of folders: a new project folder is watched from the scan that found it.
    /// </summary>
    public void Start(MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var highs = RiskSnapshot.Highs(result);
        lock (_gate)
        {
            StopWatches();
            _baseline = RiskSnapshot.From(result);
            _highs = highs;
            Targets = WatchTargets.From(result, _scanner.Environment);
            WatchAll();
            _ = _tracker.New(_processes.Capture());
            _lastLaunchLook = _time.GetUtcNow();
            Running = true;
        }
    }

    /// <summary>
    /// F28 review: a scan nobody asked to see the results of (scheduled, or a refresh behind the results). It is
    /// compared as a Watch check is: what went up is an alert, before what is compared moves, and what this scan didn't
    /// read stays. It read everything, so a new High of any rule is an alert too, unless the user keeps it
    /// (<paramref name="kept"/>); a new Medium waits for the user. It only ever adds to the folders watched; only a scan
    /// the user started replaces them (<see cref="Start"/>).
    /// </summary>
    public void Compare(MachineScanResult result, Func<Core.Risk.RiskItem, bool>? kept = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        var fresh = RiskSnapshot.From(result, kept);
        var highs = RiskSnapshot.Highs(result, kept);
        var read = WatchTargets.From(result, _scanner.Environment);
        IReadOnlyList<RiskRise> rises;
        lock (_gate)
        {
            var roots = read.Folders.Where(f => !f.IsUserLevel).Select(f => f.Root).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var after = _baseline.Merge(fresh, roots);
            rises = _baseline.ScanRises(after, _highs, highs);
            _baseline = after;
            _highs = RiskSnapshot.JoinHighs(_highs, highs, result, roots);
            StopWatches();
            Targets = Targets.With(read);
            WatchAll();
            LastCheck = _time.GetUtcNow();
        }

        if (rises.Count > 0 && WatchAlert.For(rises, _choices(), _time.GetUtcNow()) is { } alert)
        {
            Alerted?.Invoke(this, alert);
        }
    }

    private void WatchAll()
    {
        foreach (var folder in Targets.Folders)
        {
            // A project folder changes all day while an agent works in it; only its settings files matter here.
            var read = Targets.Files.Where(f => string.Equals(Path.GetDirectoryName(f), folder.Path, StringComparison.OrdinalIgnoreCase))
                .Select(Path.GetFileName).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            bool Matters(string name) => read.Contains(name) || SettingsNames.Contains(name);
            if (_folders.Watch(folder.Path, Matters, () => Changed(folder)) is { } watch)
            {
                _watches.Add(watch);
            }
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            StopWatches();
            Running = false;
        }
    }

    /// <summary>
    /// F10.1: Watch on again after it was off, on what it watched before, without a full scan result: the window may
    /// have let its scan go. Falls back to nothing when it never started.
    /// </summary>
    public bool Resume()
    {
        lock (_gate)
        {
            if (Running || Targets.Folders.Count == 0)
            {
                return Running;
            }

            WatchAll();
            _ = _tracker.New(_processes.Capture());
            _lastLaunchLook = _time.GetUtcNow();
            Running = true;
            return true;
        }
    }

    /// <summary>A change in a watched folder (from the folder watcher's thread).</summary>
    public void Changed(WatchFolder folder)
    {
        lock (_gate)
        {
            if (Running)
            {
                _debouncer.Add(folder, _time.GetUtcNow());
            }
        }
    }

    /// <summary>One timer tick: a check when the folders have been quiet for 2 s, and the 5-second process look.</summary>
    public void Tick(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<WatchFolder> batch;
        bool lookForLaunches;
        lock (_gate)
        {
            if (!Running || _checking)
            {
                return;
            }

            var now = _time.GetUtcNow();
            batch = _debouncer.Due(now);
            lookForLaunches = now - _lastLaunchLook >= LaunchInterval;
            if (lookForLaunches)
            {
                _lastLaunchLook = now;
            }

            _checking = batch.Count > 0 || lookForLaunches;
        }

        if (!_checking)
        {
            return;
        }

        try
        {
            var rises = new List<RiskRise>();
            if (batch.Count > 0)
            {
                rises.AddRange(Check(batch, cancellationToken));
            }

            if (lookForLaunches)
            {
                rises.AddRange(Launches());
            }

            // While paused or with Watch off nothing is said, but what is compared keeps up to date.
            if (rises.Count > 0 && WatchAlert.For(rises, _choices(), _time.GetUtcNow()) is { } alert)
            {
                Alerted?.Invoke(this, alert);
            }
        }
        finally
        {
            lock (_gate)
            {
                _checking = false;
            }
        }
    }

    private IReadOnlyList<RiskRise> Check(IReadOnlyList<WatchFolder> batch, CancellationToken cancellationToken)
    {
        var roots = batch.Where(f => !f.IsUserLevel).Select(f => f.Root).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        MachineScanResult result;
        try
        {
            result = _scanner.Check(roots, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            return [];
        }

        lock (_gate)
        {
            var after = _baseline.Merge(RiskSnapshot.From(result), roots);
            var rises = _baseline.RisesTo(after);
            _baseline = after;
            LastCheck = _time.GetUtcNow();
            return rises;
        }
    }

    private IReadOnlyList<RiskRise> Launches()
    {
        var all = _processes.Capture();
        var fresh = _tracker.New(all);
        if (fresh.Count == 0)
        {
            return [];
        }

        var rises = LaunchTracker.Rises(fresh, all, _launches, out var unreadable);
        lock (_gate)
        {
            foreach (var name in unreadable)
            {
                _unreadable.Add(name);
            }
        }

        return rises;
    }

    private void StopWatches()
    {
        foreach (var watch in _watches)
        {
            watch.Dispose();
        }

        _watches.Clear();
    }

    public void Dispose() => Stop();
}

/// <summary>
/// The real folder watch: a FileSystemWatcher on one folder, not its subfolders, for names, writes and sizes. A
/// folder that is gone or not allowed is simply not watched.
/// </summary>
public sealed class FileSystemFolderWatchFactory : IFolderWatchFactory
{
    public IDisposable? Watch(string folder, Func<string, bool> matters, Action changed)
    {
        ArgumentNullException.ThrowIfNull(matters);
        ArgumentNullException.ThrowIfNull(changed);
        if (!Directory.Exists(folder))
        {
            return null;
        }

        try
        {
            var watcher = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.DirectoryName,
                InternalBufferSize = 16 * 1024,
            };
            void On(string? name)
            {
                if (name is not null && matters(System.IO.Path.GetFileName(name)))
                {
                    changed();
                }
            }

            watcher.Changed += (_, e) => On(e.Name);
            watcher.Created += (_, e) => On(e.Name);
            watcher.Deleted += (_, e) => On(e.Name);
            watcher.Renamed += (_, e) =>
            {
                On(e.OldName);
                On(e.Name);
            };

            // A lost event (buffer overflow) could hide a change: check the folder anyway.
            watcher.Error += (_, _) => changed();
            watcher.EnableRaisingEvents = true;
            return watcher;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return null;
        }
    }
}
