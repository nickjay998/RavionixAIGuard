namespace Ravionix.AIGuard.Core.Projects;

/// <summary>
/// F25c: "Pause scans on battery". The folder search waits here between folders while paused; the time spent paused
/// does not count against the scan's time limits (<see cref="PausedFor"/>), so a long pause never makes a scan stop
/// early. Pausing and resuming can come from any thread.
/// </summary>
public sealed class ScanPause(TimeProvider time) : IDisposable
{
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly ManualResetEventSlim _go = new(true);
    private readonly Lock _gate = new();
    private TimeSpan _paused;
    private long _pausedAt;

    /// <summary>Raised when the scan is paused or resumed.</summary>
    public event EventHandler? Changed;

    public bool IsPaused => !_go.IsSet;

    /// <summary>The time spent paused so far, including a pause still going on.</summary>
    public TimeSpan PausedFor
    {
        get
        {
            lock (_gate)
            {
                return _go.IsSet ? _paused : _paused + _time.GetElapsedTime(_pausedAt);
            }
        }
    }

    public void Pause()
    {
        lock (_gate)
        {
            if (!_go.IsSet)
            {
                return;
            }

            _pausedAt = _time.GetTimestamp();
            _go.Reset();
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    public void Resume()
    {
        lock (_gate)
        {
            if (_go.IsSet)
            {
                return;
            }

            _paused += _time.GetElapsedTime(_pausedAt);
            _go.Set();
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Returns at once unless paused; then waits for <see cref="Resume"/> or a cancel.</summary>
    public void WaitWhilePaused(CancellationToken cancellationToken) => _go.Wait(cancellationToken);

    public void Dispose() => _go.Dispose();
}
