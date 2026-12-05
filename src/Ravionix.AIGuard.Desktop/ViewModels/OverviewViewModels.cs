using System.ComponentModel;
using System.Windows.Input;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Fix;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>How a tile reads at a glance. The status is always spelled out too, so colour is never the only signal.</summary>
public enum TileTone
{
    Clear = 0,
    Check = 1,
    Urgent = 2,
    NotChecked = 3,
}

/// <summary>F14: the four tiles' icon chips.</summary>
public enum TileKind
{
    Agents,
    AddOns,
    Keys,
    Fakes,
}

/// <summary>One of the four tiles on the Overview (F6): AI agents, Add-ons, Keys at risk, Fake AI apps.</summary>
public sealed class TileViewModel(string label, int count, string status, TileTone tone)
{
    public string Label { get; } = label;

    public int Count { get; } = count;

    public string Status { get; } = status;

    public TileTone Tone { get; } = tone;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Label}: {Count}, {Status}" + (Destination.Length > 0 ? $". {Destination}" : string.Empty);

    /// <summary>The label with its access key ("_Keys at risk") (F8.1).</summary>
    public string AccessLabel { get; internal set; } = label;

    /// <summary>Where the tile goes: "Opens the Agents tab", "Shows the keys at risk on the Findings tab".</summary>
    public string Destination { get; internal set; } = string.Empty;

    /// <summary>F14: which icon chip the tile shows.</summary>
    public TileKind Kind { get; internal set; }

    /// <summary>The tile is a button (F8.1); this is what it does.</summary>
    public ICommand? Command { get; internal set; }

    /// <summary>The tile for one kind of finding: all clear, how many to check, or only notes.</summary>
    internal static TileViewModel For(string label, IReadOnlyCollection<ItemViewModel> items, bool checkedAtAll = true)
    {
        if (!checkedAtAll)
        {
            return new TileViewModel(label, 0, "Not checked", TileTone.NotChecked);
        }

        var high = items.Count(i => i.Severity == Severity.High);
        var check = items.Count(i => i.Severity >= Severity.Medium);
        return high > 0 ? new TileViewModel(label, items.Count, $"{check} to check now", TileTone.Urgent)
            : check > 0 ? new TileViewModel(label, items.Count, $"{check} to check", TileTone.Check)
            : items.Count > 0 ? new TileViewModel(label, items.Count, items.Count == 1 ? "1 note" : $"{items.Count} notes", TileTone.Clear)
            : new TileViewModel(label, 0, "All clear", TileTone.Clear);
    }
}

public enum DiffKind
{
    Removed = 0,
    Added = 1,

    /// <summary>F9: an entry next to the one removed, shown unchanged for context.</summary>
    Context = 2,
}

/// <summary>One line of "What will change": red for the value going, green for the value or line coming, plain for the lines around it.</summary>
public sealed record DiffLine(DiffKind Kind, string Text)
{
    public string Sign => Kind switch { DiffKind.Removed => "−", DiffKind.Added => "+", _ => " " };

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => Kind switch { DiffKind.Removed => "Removed: ", DiffKind.Added => "Added: ", _ => "Stays: " } + Text;
}

/// <summary>
/// The fix preview dialog (F6). It shows exactly what the plan will write, and nothing is written unless the
/// user chooses Apply fix; Cancel is the default. <see cref="Message"/> is the same plain text the yes/no
/// confirmation has always shown, so a confirmation without this dialog still shows the whole change.
/// </summary>
public sealed partial class FixPreviewViewModel : INotifyPropertyChanged
{
    private readonly Func<string, (bool Opened, string? Reason)> _open;
    private string _locationNote = string.Empty;

    internal FixPreviewViewModel(FixPlan plan, ItemViewModel? item, string counter, Func<string, (bool Opened, string? Reason)> open)
    {
        ArgumentNullException.ThrowIfNull(plan);
        _open = open;
        RuleId = plan.RuleId;
        Severity = item?.Severity ?? Severity.Info;
        LevelText = item?.LevelText ?? Levels.Text(Severity);
        Counter = counter;
        Title = plan.Title;
        Why = WhereYouCanAct(item?.WhyItMatters ?? string.Empty, plan);
        FilePath = plan.FilePath;
        Notes = plan.Notes;
        Plan = plan;
        IsRemoval = plan.Removals.Count > 0;
        Lines = IsRemoval
            ? Context(plan.Removals)
            : plan.Inserts.Count > 0
            ? [.. plan.Inserts.Select(i => new DiffLine(DiffKind.Added, i.Display))]
            : [new DiffLine(DiffKind.Removed, $"\"{plan.SettingName}\": {plan.OldJson}"), new DiffLine(DiffKind.Added, $"\"{plan.SettingName}\": {plan.NewJson}")];
        DiffHeader = IsRemoval
            ? $"{(plan.Removals.Count == 1 ? "One entry removed from" : $"{plan.Removals.Count} entries removed from")} {Settings(plan.Scope)}"
            : plan.Inserts.Count > 0
            ? $"{(plan.Inserts.Count == 1 ? "One line added to" : $"{plan.Inserts.Count} lines added to")} {Settings(plan.Scope)}"
            : $"One value in {Settings(plan.Scope)}";
        UndoNote = IsRemoval
            ? plan.Undoable
                ? "Only this entry is removed; the rest of the file stays as it is. You can undo it any time from History."
                : string.Join(" ", new[] { FixPlanner.NoUndoNote }.Concat(plan.Notes.Where(n => n.StartsWith("The token is still valid", StringComparison.Ordinal))))
            : plan.Inserts.Count > 0
            ? "Only these lines are added; nothing already in the file changes. You can undo it any time from History."
            : "Only this one value changes. You can undo it any time from History.";
        CopyPaths = [.. plan.Copies.Select(c => c.FilePath)];
        (OnlyCopies, CopiesText) = Copies(plan, item);
        Message = plan.Preview + "\n\nMake this change?";
        ShowLocationCommand = new RelayCommand(ShowLocation, () => true);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>F26: an item found in many folders offers the other folders the same way as copies, each its own fix and undo.</summary>
    internal static (bool Only, string Text) Copies(FixPlan plan, ItemViewModel? item)
    {
        var count = plan.Copies.Count;
        var only = plan.Copies.All(p => item?.CopyFolders.Any(c => p.FilePath.StartsWith(c, StringComparison.OrdinalIgnoreCase)) == true);
        return (only, only
            ? count == 1 ? "Also remove it from 1 copy" : $"Also remove it from {count} copies"
            : count == 1 ? "Also remove it from the other place that has it" : $"Also remove it from the other {count} places that have it");
    }

    public string RuleId { get; }

    public Severity Severity { get; }

    public string LevelText { get; }

    /// <summary>"Fix 2 of 5" while walking through "Fix N now"; empty for a single fix.</summary>
    public string Counter { get; }

    public bool HasCounter => Counter.Length > 0;

    /// <summary>"Skip this one" (F7) is offered only while walking through "Fix N now".</summary>
    public bool CanSkip => HasCounter;

    /// <summary>True when the user chose Skip this one: nothing is written and the walk moves on.</summary>
    public bool Skipped { get; private set; }

    public void Skip() => Skipped = CanSkip;

    /// <summary>F28: this fix and the ones after it in "Fix N now"; 0 for a single fix.</summary>
    public int RestCount { get; init; }

    /// <summary>F28: "Apply all the rest (N)" is offered in the walk when more than this fix is left.</summary>
    public bool HasRest => HasCounter && RestCount > 1;

    /// <summary>F28: the user chose Apply all the rest: nothing is written here; the list of every remaining change opens.</summary>
    public bool ApplyRest { get; private set; }

    public void ChooseRest() => ApplyRest = HasRest;

    public string Title { get; }

    public string Why { get; }

    public bool HasWhy => Why.Length > 0;

    public string DiffHeader { get; }

    public IReadOnlyList<DiffLine> Lines { get; }

    /// <summary>The settings file the fix writes, shown with the diff.</summary>
    public string FilePath { get; }

    /// <summary>Other files, restarts and launch flags the user should know about before saying yes.</summary>
    public IReadOnlyList<string> Notes { get; }

    public bool HasNotes => Notes.Count > 0;

    public string UndoNote { get; }

    /// <summary>F9: a removal. The apply button says "Remove it".</summary>
    public bool IsRemoval { get; }

    public bool IsChange => !IsRemoval;

    /// <summary>F9: the copies the same removal can be made in, each its own fix; listed under the checkbox.</summary>
    public IReadOnlyList<string> CopyPaths { get; }

    public bool HasCopies => CopyPaths.Count > 0;

    public string CopiesText { get; }

    /// <summary>F26: the other files are all copies of the folder; false when some are other folders with the same thing.</summary>
    public bool OnlyCopies { get; }

    /// <summary>"Also remove it from N copies" (or "the other N places"): unticked unless the user ticks it.</summary>
    public bool AlsoCopies { get; set; }

    internal FixPlan Plan { get; }

    /// <summary>The whole change as plain text, ending "Make this change?".</summary>
    public string Message { get; }

    public ICommand ShowLocationCommand { get; }

    /// <summary>Set when the location could not be opened: the reason and the path as text.</summary>
    public string LocationNote
    {
        get => _locationNote;
        private set
        {
            _locationNote = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(LocationNote)));
        }
    }

    /// <summary>
    /// F10 (the reviewer, on F9): in a removal's preview, "It appears in 39 places" becomes what this preview can act
    /// on: the entries in this file and the other files listed under the checkbox.
    /// </summary>
    private static string WhereYouCanAct(string why, FixPlan plan)
    {
        if (plan.Removals.Count == 0)
        {
            return why;
        }

        var here = plan.Removals.Count == 1 ? "It is in this file once" : $"It is in this file {plan.Removals.Count} times";
        var elsewhere = plan.Copies.Count switch
        {
            0 => ".",
            1 => ", and in 1 more file listed below.",
            var n => $", and in {n} more files listed below.",
        };
        return Places().Replace(why, $" {here}{elsewhere}");
    }

    [System.Text.RegularExpressions.GeneratedRegex(@" It appears in \d+ places\.", System.Text.RegularExpressions.RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial System.Text.RegularExpressions.Regex Places();

    /// <summary>
    /// F9: each removed entry in red with the entries around it, in the file's order; an entry that is context for
    /// two removals is shown once.
    /// </summary>
    private static List<DiffLine> Context(IReadOnlyList<FixRemoval> removals)
    {
        var lines = new List<DiffLine>();
        foreach (var removal in removals)
        {
            foreach (var before in removal.Before)
            {
                if (lines.Count == 0 || lines[^1] != new DiffLine(DiffKind.Context, before))
                {
                    lines.Add(new DiffLine(DiffKind.Context, before));
                }
            }

            lines.Add(new DiffLine(DiffKind.Removed, removal.Display));
            lines.AddRange(removal.After.Select(a => new DiffLine(DiffKind.Context, a)));
        }

        return lines;
    }

    private static string Settings(ConfigScope scope) => scope switch
    {
        ConfigScope.User => "your Claude Code settings",
        ConfigScope.Project => "this project's shared Claude Code settings",
        _ => "this project's local Claude Code settings",
    };

    private void ShowLocation()
    {
        var (opened, reason) = _open(FilePath);
        LocationNote = opened ? string.Empty : $"The location was not opened ({reason}) It is: {FilePath}";
    }
}
