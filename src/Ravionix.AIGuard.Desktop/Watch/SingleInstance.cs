namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F10.1: one AI Guard per Windows session. The first run holds a named mutex and waits on a named event; a second run
/// finds the mutex taken, sets the event (the first one brings its window forward) and exits, so there is never a
/// second watcher. Both names are local to the session; nothing is started and nothing leaves the PC.
/// </summary>
public sealed class SingleInstance : IDisposable
{
    public const string DefaultName = "RavionixAIGuard.Desktop";

    private readonly Mutex _mutex;
    private readonly EventWaitHandle _show;
    private readonly bool _owned;
    private RegisteredWaitHandle? _wait;

    public SingleInstance(string name = DefaultName)
    {
        _mutex = new Mutex(initiallyOwned: true, $@"Local\{name}.Instance", out _owned);
        _show = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\{name}.Show");
    }

    /// <summary>True for the first run; false when AI Guard is already running.</summary>
    public bool IsFirst => _owned;

    /// <summary>A second run: asks the first one to show its window.</summary>
    public void SignalFirst() => _show.Set();

    /// <summary>The first run: <paramref name="show"/> is called (on a pool thread) each time a second run starts.</summary>
    public void OnSecondLaunch(Action show)
    {
        ArgumentNullException.ThrowIfNull(show);
        _wait = ThreadPool.RegisterWaitForSingleObject(_show, (_, _) => show(), null, Timeout.Infinite, executeOnlyOnce: false);
    }

    public void Dispose()
    {
        _wait?.Unregister(null);
        if (_owned)
        {
            _mutex.ReleaseMutex();
        }

        _mutex.Dispose();
        _show.Dispose();
    }
}
