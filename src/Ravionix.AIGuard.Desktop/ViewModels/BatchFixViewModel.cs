using Ravionix.AIGuard.Fix;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// F28: "Apply all the rest": every remaining change in "Fix N now" on one screen, each with its file and its exact
/// before and after. Each is ticked unless the user unticks it, except one that can't be undone (a removed token), which
/// waits for the user's own tick. Nothing is written from here: the window applies the ticked ones in order, after
/// Windows Hello, and only ever a change listed here.
/// </summary>
public sealed class BatchFixViewModel
{
    internal BatchFixViewModel(string title, string intro, IEnumerable<(ItemViewModel Item, FixPlan Plan)> fixes)
    {
        Title = title;
        Intro = intro;
        Rows = [.. fixes.Select(f => new BatchFixRow(f.Item, f.Plan))];
    }

    public string Title { get; }

    public string Intro { get; }

    public IReadOnlyList<BatchFixRow> Rows { get; }

    /// <summary>The whole list as plain text, for a confirmation without this screen.</summary>
    public string Message => string.Join("\n\n", Rows.Select(r => r.Plan.Preview)) + $"\n\nMake these {Rows.Count} changes?";

    internal IReadOnlyList<BatchFixRow> Ticked => [.. Rows.Where(r => r.Apply)];
}

/// <summary>F28: one change on the "Apply all the rest" list: what, where, the exact before and after, and its tick.</summary>
public sealed class BatchFixRow : System.ComponentModel.INotifyPropertyChanged
{
    private bool _apply;
    private bool _alsoCopies;

    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;

    internal BatchFixRow(ItemViewModel item, FixPlan plan)
    {
        Item = item;
        Plan = plan;
        Title = plan.Title;
        RuleId = item.RuleId;
        LevelText = item.LevelText;
        FilePath = plan.FilePath;
        Change = plan.Preview;
        _apply = plan.Undoable;
        CopiesChange = Copied(plan);
        (OnlyCopies, CopiesText) = FixPreviewViewModel.Copies(plan, item);
        NoUndoText = plan.Undoable ? string.Empty : string.Join(" ", new[] { FixPlanner.NoUndoNote }.Concat(plan.Notes.Where(n => n.StartsWith("The token is still valid", StringComparison.Ordinal))));
    }

    public string Title { get; }

    /// <summary>The finding's rule.</summary>
    public string RuleId { get; }

    public string LevelText { get; }

    /// <summary>"High · Turn bypass mode off".</summary>
    public string Heading => $"{LevelText} · {Title}";

    public string FilePath { get; }

    /// <summary>The exact change, as the single fix's preview says it (before and after, or the lines removed or added).</summary>
    public string Change { get; }

    /// <summary>Ticked unless the user unticks it, or it can't be undone: that one is for the user to tick.</summary>
    public bool Apply
    {
        get => _apply;
        set
        {
            _apply = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(Apply)));
            if (!value && _alsoCopies)
            {
                AlsoCopies = false;
            }
        }
    }

    public bool CanUndo => Plan.Undoable;

    public bool CannotUndo => !CanUndo;

    /// <summary>Why this one can't be undone, with the warning that the token still works; empty when it can.</summary>
    public string NoUndoText { get; }

    /// <summary>F9: the same removal in other files can be made too, each its own fix, as in the single preview.</summary>
    public bool HasCopies => Plan.Copies.Count > 0;

    public string CopiesText { get; }

    internal bool OnlyCopies { get; }

    /// <summary>"Also remove it from N copies": unticked unless the user ticks it. It goes with its row, so ticking it ticks the row.</summary>
    public bool AlsoCopies
    {
        get => _alsoCopies;
        set
        {
            _alsoCopies = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(AlsoCopies)));
            if (value && !_apply)
            {
                Apply = true;
            }
        }
    }

    /// <summary>The copies' exact changes, when the user ticks them.</summary>
    public string CopiesChange { get; }

    private static string Copied(FixPlan plan) => string.Join("\n\n", plan.Copies.Select(c => c.Preview));

    /// <summary>The file changed under this row: <paramref name="plan"/> is no longer what was listed and ticked here.</summary>
    internal bool IsDifferent(FixPlan plan) => plan.Preview != Change || (AlsoCopies && Copied(plan) != CopiesChange);

    public string AutomationName => $"{LevelText}: {Title}, in {FilePath}";

    /// <summary>F18: read out by its words.</summary>
    public override string ToString() => AutomationName;

    internal ItemViewModel Item { get; }

    internal FixPlan Plan { get; }
}
