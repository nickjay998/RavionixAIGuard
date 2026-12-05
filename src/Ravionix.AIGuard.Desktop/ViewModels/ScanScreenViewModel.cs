using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Projects;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F17 (owner-approved): the full-screen scan view. One row per real stage of the scan, in the order it runs; a row's
/// result is set once, when its stage ends, and never changes after ("Nothing found" or "3 to check", never a bare
/// "Done"). The outer ring fills by stages ended, not by a guess at time. The AI tools found, and a feed of findings by
/// their masked titles only (never evidence or a secret). At the end the three counters become the results' own totals.
/// A screen reader hears the feed at most every few seconds, not every line.
/// </summary>
public sealed class ScanScreenViewModel : INotifyPropertyChanged
{
    /// <summary>The shortest gap between two announcements of new findings.</summary>
    public static readonly TimeSpan AnnounceEvery = TimeSpan.FromSeconds(4);

    private readonly TimeProvider _time;
    private DateTimeOffset _lastAnnounced = DateTimeOffset.MinValue;
    private string? _endedSinceAnnounced;
    private readonly HashSet<(string Title, Core.Findings.Severity Severity)> _seen = [];
    private bool _changedSinceAnnounced;
    private string _nowText = "Starting…";
    private string _liveText = string.Empty;
    private int _high;
    private int _medium;
    private int _info;
    private bool _isComplete;
    private string _reason = string.Empty;

    public ScanScreenViewModel(TimeProvider time)
    {
        _time = time ?? throw new ArgumentNullException(nameof(time));
        Stages = new ObservableCollection<ScanStageViewModel>(
        [
            new(ScanStage.ProjectFolders, "Looking for project folders", "Searching your drives for folders set up for AI tools"),
            new(ScanStage.ClaudeCode, "Checking Claude Code", "Permissions, tool servers and hooks in its settings"),
            new(ScanStage.OtherApps, "Checking the other AI apps", "Cursor, VS Code, Copilot CLI, Codex, Gemini and more"),
            new(ScanStage.Account, "Your Windows account", "Admin rights and what AI tools can reach"),
            new(ScanStage.ToolServers, "Tool servers in several apps", "The same server added to many AI apps"),
            new(ScanStage.AddOns, "Checking add-ons", "Skills, plugins, rules and MCP packages"),
            new(ScanStage.FakeApps, "Checking for fake AI apps", "Signatures and publishers"),
            new(ScanStage.LeakedKeys, "Leaked keys", "Keys in AI tools' settings, .env files and shell profiles"),
            new(ScanStage.ReadableKeys, "Keys AI tools can read", "History, sign-in files and SSH keys"),
        ]);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<ScanStageViewModel> Stages { get; }

    public ObservableCollection<string> Tools { get; } = [];


    /// <summary>"Scanning this PC"; at the end "Scan complete" only when every check ran to the end, else "Scan finished".</summary>
    public string Title => !IsComplete ? "Scanning this PC" : IsPartial ? "Scan finished" : "Scan complete";

    /// <summary>F17.1 (Advisor): the scan ended with a check stopped early, skipped or cancelled; the sub-line says which, in amber.</summary>
    public bool IsPartial => IsComplete && Stages.Any(s => s.State != StageRowState.Done);

    public string NowText
    {
        get => _nowText;
        private set => Set(ref _nowText, value);
    }

    /// <summary>For the polite live region: new findings in a short sentence, at most every <see cref="AnnounceEvery"/>.</summary>
    public string LiveText
    {
        get => _liveText;
        private set => Set(ref _liveText, value);
    }

    public int High
    {
        get => _high;
        private set => Set(ref _high, value);
    }

    public int Medium
    {
        get => _medium;
        private set => Set(ref _medium, value);
    }

    public int Info
    {
        get => _info;
        private set => Set(ref _info, value);
    }

    public bool IsComplete
    {
        get => _isComplete;
        private set
        {
            Set(ref _isComplete, value);
            Raise(nameof(Title), nameof(IsWorking), nameof(IsPartial), nameof(ToolsNote));
        }
    }

    /// <summary>Still scanning: Cancel shows, and the sweep turns.</summary>
    public bool IsWorking => !IsComplete;

    /// <summary>Stages ended (done, stopped early or skipped), 0 to 1: how far the outer ring is filled.</summary>
    public double Fraction => (double)Stages.Count(s => s.IsFinal) / Stages.Count;

    public bool HasTools => Tools.Count > 0;


    /// <summary>"None yet" while scanning, "No AI tools found" at the end, empty once one is found.</summary>
    public string ToolsNote => HasTools ? string.Empty : IsComplete ? "No AI tools found" : "None yet";

    /// <summary>
    /// F25d: back to the start for this kind of scan. The project-folder row says what it does (a Quick scan searches no
    /// drive), and <paramref name="reason"/> says why a scan the user didn't start is running.
    /// </summary>
    public void Reset(Core.Projects.ScanType type, string? reason = null)
    {
        var (title, detail) = type switch
        {
            Core.Projects.ScanType.Quick => ("Known project folders", "Project folders your AI tools record"),
            Core.Projects.ScanType.Full => ("Looking for project folders", "Searching the drives ticked in Where to search"),
            _ => ("Looking for project folders", "Searching the drives and folders you picked"),
        };
        Stages.First(s => s.Stage == ScanStage.ProjectFolders).Rename(title, detail);
        Reason = reason ?? string.Empty;
        Reset();
    }

    /// <summary>F25d: why this scan is running when the user didn't start it ("Watch is on, so …"); empty otherwise.</summary>
    public string Reason
    {
        get => _reason;
        private set
        {
            Set(ref _reason, value);
            Raise(nameof(HasReason));
        }
    }

    public bool HasReason => _reason.Length > 0;

    /// <summary>Back to the start: every row waiting, nothing found yet.</summary>
    public void Reset()
    {
        foreach (var stage in Stages)
        {
            stage.Reset();
        }

        Tools.Clear();
        _seen.Clear();
        High = Medium = Info = 0;
        NowText = "Starting…";
        LiveText = string.Empty;
        _endedSinceAnnounced = null;
        _changedSinceAnnounced = false;
        _lastAnnounced = DateTimeOffset.MinValue;
        IsComplete = false;
        Raise(nameof(Fraction), nameof(HasTools), nameof(ToolsNote));
    }

    public void Apply(ScanProgress progress)
    {
        ArgumentNullException.ThrowIfNull(progress);
        if (IsComplete)
        {
            return;
        }

        if (progress.Totals is { } totals)
        {
            High = totals.High;
            Medium = totals.Medium;
            Info = totals.Info;
            return;
        }

        if (progress.Tool is { Length: > 0 } tool)
        {
            if (!Tools.Contains(tool, StringComparer.Ordinal))
            {
                Tools.Add(tool);
                Raise(nameof(HasTools), nameof(ToolsNote));
            }

            return;
        }

        var row = progress.Stage is { } id ? Stages.FirstOrDefault(s => s.Stage == id) : null;
        if (progress.Found is { } found)
        {
            if (row is { IsFinal: true })
            {
                return; // A stage's findings come before its final count; nothing is added to a stage that has ended.
            }

            // F26: the same thing found again (in another folder, or by another check) is counted once, as the results
            // page shows it; the end replaces these with the results' own totals.
            if (!_seen.Add((found.Title, found.Severity)))
            {
                return;
            }

            Count(found.Severity);
            row?.AddLive();
            _changedSinceAnnounced = true;
            Announce();
            return;
        }

        if (row is not null && progress.State is { } state)
        {
            var wasFinal = row.IsFinal;
            row.Set(state, progress.Count, progress.GoodToKnow);
            Raise(nameof(Fraction));
            if (!wasFinal && row.IsFinal)
            {
                _endedSinceAnnounced = $"{row.Title}: {row.Result}";
                Announce();
            }
        }

        if (progress.State is null or StageState.Running)
        {
            NowText = progress.Text;
        }
    }

    /// <summary>
    /// The scan finished. "9 checks done" only when all nine ran to the end; otherwise "8 of 9 checks done · 1 stopped
    /// early" (or skipped, or cancelled), so the header never claims more than happened.
    /// </summary>
    public void Complete()
    {
        var done = Stages.Count(s => s.State == StageRowState.Done);
        var parts = new List<string>();
        void Say(StageRowState state, string words)
        {
            var n = Stages.Count(s => s.State == state);
            if (n > 0)
            {
                parts.Add($"{n} {words}");
            }
        }

        Say(StageRowState.StoppedEarly, "stopped early");
        Say(StageRowState.Skipped, "skipped");
        Say(StageRowState.Cancelled, "cancelled");
        Say(StageRowState.Waiting, "not run");
        Say(StageRowState.Running, "not finished");
        NowText = parts.Count == 0
            ? $"{done} check{(done == 1 ? string.Empty : "s")} done"
            : $"{done} of {Stages.Count} checks done · {string.Join(" · ", parts)}";
        IsComplete = true;
        LiveText = $"{Title}. {NowText}. {High} serious, {Medium} to check soon, {Info} good to know.";
    }

    /// <summary>The user cancelled: the running stage says so; nothing after it ran.</summary>
    public void Cancelled()
    {
        foreach (var stage in Stages.Where(s => s.State == StageRowState.Running))
        {
            stage.Cancel();
        }

        NowText = "Cancelled";
    }

    private void Count(Severity severity)
    {
        switch (severity)
        {
            case Severity.High:
                High++;
                break;
            case Severity.Medium:
                Medium++;
                break;
            default:
                Info++;
                break;
        }

    }

    /// <summary>
    /// F19: the polite live region hears the latest check that ended and the counters, at most every
    /// <see cref="AnnounceEvery"/>; what changes in between is said next time.
    /// </summary>
    private void Announce()
    {
        var now = _time.GetUtcNow();
        if (now - _lastAnnounced < AnnounceEvery || (_endedSinceAnnounced is null && !_changedSinceAnnounced))
        {
            return;
        }

        var counts = $"{High} serious, {Medium} to check soon, {Info} good to know so far.";
        LiveText = _endedSinceAnnounced is { } ended ? $"{ended}. {counts}" : counts;
        _endedSinceAnnounced = null;
        _changedSinceAnnounced = false;
        _lastAnnounced = now;
    }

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

public enum StageRowState
{
    Waiting,
    Running,
    Done,
    StoppedEarly,
    Skipped,
    Cancelled,
}

/// <summary>One row of the Checks list. Its result is set once, when the stage ends, and then never changes.</summary>
public sealed class ScanStageViewModel(ScanStage stage, string title, string detail) : INotifyPropertyChanged
{
    private StageRowState _state;
    private int? _count;
    private int? _goodToKnow;
    private int _live;

    public event PropertyChangedEventHandler? PropertyChanged;

    public ScanStage Stage { get; } = stage;

    private string _title = title;
    private string _detail = detail;

    public string Title => _title;

    public string Detail => _detail;

    /// <summary>F25d: the row's words for this kind of scan (the project-folder row differs for Quick, Full and Custom).</summary>
    public void Rename(string title, string detail)
    {
        _title = title;
        _detail = detail;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Title)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Detail)));
    }

    public StageRowState State => _state;

    public int? Count => _count;

    /// <summary>Ended: its count and words are final.</summary>
    public bool IsFinal => _state is StageRowState.Done or StageRowState.StoppedEarly or StageRowState.Skipped or StageRowState.Cancelled;

    public bool IsRunning => _state == StageRowState.Running;

    public bool IsDone => _state is StageRowState.Done;

    /// <summary>"12 folders", "3 to check", "Nothing found", "Stopped early", "Skipped" or "Cancelled"; empty while waiting or running.</summary>
    public string Result => _state switch
    {
        StageRowState.Done when Stage == ScanStage.ProjectFolders => _count is > 0 ? Plural(_count.Value, "folder") : "No folders found",
        StageRowState.Done => ToCheckText(),
        StageRowState.StoppedEarly when _count is > 0 => Stage == ScanStage.ProjectFolders
            ? $"Stopped early · {Plural(_count.Value, "folder")}"
            : $"Stopped early · {ToCheckText()}",
        StageRowState.StoppedEarly when _goodToKnow is > 0 => $"Stopped early · {ToCheckText()}",
        StageRowState.StoppedEarly => "Stopped early",
        StageRowState.Skipped => "Skipped",
        StageRowState.Cancelled => "Cancelled",
        StageRowState.Running when _live > 0 && Stage != ScanStage.ProjectFolders => $"{_live.ToString(CultureInfo.CurrentCulture)} so far",
        _ => string.Empty,
    };

    /// <summary>The row in words for a screen reader: "Checking add-ons: 3 to check".</summary>
    public string AutomationName => _state switch
    {
        StageRowState.Waiting => $"{Title}: waiting",
        StageRowState.Running => _live > 0 && Stage != ScanStage.ProjectFolders ? $"{Title}: running, {_live} so far" : $"{Title}: running",
        _ => $"{Title}: {Result}",
    };

    /// <summary>F18: a list row is read out by its words.</summary>
    public override string ToString() => AutomationName;

    /// <summary>F19: one more finding while the stage runs ("3 so far"); its final count replaces this when it ends.</summary>
    internal void AddLive()
    {
        if (IsFinal)
        {
            return;
        }

        _live++;
        Changed();
    }

    internal void Reset()
    {
        _state = StageRowState.Waiting;
        _count = null;
        _goodToKnow = null;
        _live = 0;
        Changed();
    }

    /// <summary>
    /// F26: only items to check are "to check"; items that are only good to know are named after them: "3 to check · and
    /// 12 good to know", "Nothing to check · 4 good to know", or "Nothing found".
    /// </summary>
    private string ToCheckText()
    {
        var check = _count ?? 0;
        var know = _goodToKnow ?? 0;
        return (check, know) switch
        {
            (0, 0) => "Nothing found",
            (0, _) => $"Nothing to check · {know.ToString(CultureInfo.CurrentCulture)} good to know",
            (_, 0) => $"{check.ToString(CultureInfo.CurrentCulture)} to check",
            _ => $"{check.ToString(CultureInfo.CurrentCulture)} to check · and {know.ToString(CultureInfo.CurrentCulture)} good to know",
        };
    }

    internal void Set(StageState state, int? count, int? goodToKnow = null)
    {
        if (IsFinal)
        {
            return; // Truthful: a count shown as final never changes.
        }

        _state = state switch
        {
            StageState.Running => StageRowState.Running,
            StageState.Done => StageRowState.Done,
            StageState.StoppedEarly => StageRowState.StoppedEarly,
            _ => StageRowState.Skipped,
        };
        _count = state is StageState.Done or StageState.StoppedEarly ? count : null;
        _goodToKnow = state is StageState.Done or StageState.StoppedEarly ? goodToKnow : null;
        Changed();
    }

    internal void Cancel()
    {
        if (IsFinal)
        {
            return;
        }

        _state = StageRowState.Cancelled;
        Changed();
    }

    private static string Plural(int n, string word) => $"{n.ToString(CultureInfo.CurrentCulture)} {word}{(n == 1 ? string.Empty : "s")}";

    private void Changed()
    {
        foreach (var name in new[] { nameof(State), nameof(Count), nameof(IsFinal), nameof(IsRunning), nameof(IsDone), nameof(Result), nameof(AutomationName) })
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
