using System.Globalization;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// The whole-scan ceiling (M7a): how long a scan may run and how many files it may open. Reaching
/// either stops the remaining stages; what was found so far is kept and the report says what was not
/// inspected. The Claude Code stage always finishes (it has its own per-file and per-list limits).
/// </summary>
public sealed record ScanBudget
{
    public TimeSpan MaxDuration { get; init; } = TimeSpan.FromMinutes(10);

    public int MaxFilesOpened { get; init; } = 50_000;
}

/// <summary>Watches one scan against its <see cref="ScanBudget"/>, checking at every file opened and at each stage.</summary>
internal sealed class ScanBudgetTracker : IDisposable
{
    private readonly ScanBudget _budget;
    private readonly TimeProvider _time;
    private readonly SafeFileReader _reader;
    private readonly CancellationTokenSource _stop;
    private readonly DateTimeOffset _start;
    private readonly int _openedAtStart;
    private readonly Projects.ScanPause? _pause;

    public ScanBudgetTracker(ScanBudget budget, TimeProvider time, SafeFileReader reader, CancellationToken user, Projects.ScanPause? pause = null)
    {
        _budget = budget;
        _time = time;
        _reader = reader;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(user);
        _start = time.GetUtcNow();
        _openedAtStart = reader.OpenedPaths.Count;
        _pause = pause;
        _reader.FileOpened += Check;
    }

    public CancellationToken Token => _stop.Token;

    /// <summary>Which limit was reached, or null.</summary>
    public string? Reached { get; private set; }

    public void Check()
    {
        if (Reached is not null)
        {
            return;
        }

        if (_reader.OpenedPaths.Count - _openedAtStart > _budget.MaxFilesOpened)
        {
            Reached = string.Create(CultureInfo.InvariantCulture, $"the limit of {_budget.MaxFilesOpened:N0} files opened per scan");
        }
        else if (_time.GetUtcNow() - _start - (_pause?.PausedFor ?? TimeSpan.Zero) > _budget.MaxDuration)
        {
            Reached = string.Create(CultureInfo.InvariantCulture, $"the time limit of {_budget.MaxDuration.TotalMinutes:0.#} minutes per scan");
        }

        if (Reached is not null)
        {
            _stop.Cancel();
        }
    }

    public void Dispose()
    {
        _reader.FileOpened -= Check;
        _stop.Dispose();
    }
}
