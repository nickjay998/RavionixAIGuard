namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F10: gathers file changes until the folder has been quiet for <see cref="Quiet"/> (2 s), then hands them over
/// as one batch, so one settings save, which editors often write in several steps, becomes one check and at most
/// one notification. A state machine with the time passed in, so it is tested without timers.
/// </summary>
public sealed class ChangeDebouncer(TimeSpan quiet)
{
    public static readonly TimeSpan DefaultQuiet = TimeSpan.FromSeconds(2);

    private readonly HashSet<WatchFolder> _pending = [];
    private DateTimeOffset _last;

    public TimeSpan Quiet { get; } = quiet;

    public bool HasPending => _pending.Count > 0;

    /// <summary>A change seen in a watched folder at <paramref name="now"/>.</summary>
    public void Add(WatchFolder folder, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(folder);
        _pending.Add(folder);
        _last = now;
    }

    /// <summary>The batch once everything has been quiet long enough; otherwise empty, and the changes wait.</summary>
    public IReadOnlyList<WatchFolder> Due(DateTimeOffset now)
    {
        if (_pending.Count == 0 || now - _last < Quiet)
        {
            return [];
        }

        var batch = _pending.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
        _pending.Clear();
        return batch;
    }
}
