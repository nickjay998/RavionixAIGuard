using System.Globalization;
using System.Windows.Input;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Fix;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// The rating banner. The level is always spelled out and marked with a glyph, so it never depends
/// on colour alone, and the screen-reader name carries the label and the reason.
/// </summary>
public sealed class RatingViewModel(RiskReport report)
{
    public MachineRating Level { get; } = report.Rating;

    public string Label { get; } = report.RatingLabel;

    /// <summary>F14: the rating in the Command center's pill, in capitals ("ACT NOW"); the same words.</summary>
    public string LabelCaps { get; } = report.RatingLabel.ToUpperInvariant();

    public string Glyph { get; } = report.Rating switch
    {
        MachineRating.ActNow => "!!",
        MachineRating.CheckSoon => "!",
        _ => "i",
    };

    public string Text => $"Overall: {Label}";

    public string Reason { get; } = report.RatingReason;

    public string Rule { get; } = RatingLabels.Rule;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"Overall rating: {Label}. {Reason}";
}

/// <summary>
/// One merged finding for display. Every value comes from <see cref="RiskItem"/>, which is built from
/// findings that were masked and sanitised by the scanners, so nothing here can hold a full secret.
/// The fix section, when there is one, shows the exact change or why there is no one-click fix. The
/// subtitle (F4) names the add-on or file, so items with the same title can be told apart in the list.
/// </summary>
public sealed class ItemViewModel(RiskItem item, FixOffer? fix = null, string? subtitle = null) : System.ComponentModel.INotifyPropertyChanged
{
    private readonly GuidedFix _guide = GuidedFixes.For(item);
    private string _keptText = string.Empty;

    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;

    /// <summary>
    /// F28: "Kept on purpose on Oct 29" while the user keeps this finding (its evidence unchanged since); empty
    /// otherwise. A kept finding stays listed and no longer counts.
    /// </summary>
    public string KeptText
    {
        get => _keptText;
        internal set
        {
            _keptText = value ?? string.Empty;
            foreach (var name in new[] { nameof(KeptText), nameof(IsKept), nameof(CanKeep), nameof(RowLine), nameof(AutomationName) })
            {
                PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(name));
            }
        }
    }

    public bool IsKept => _keptText.Length > 0;

    /// <summary>F28: "Keep this, I know the risk" is offered for High and Medium findings not already kept.</summary>
    public bool CanKeep => !IsKept && Severity >= Severity.Medium;

    /// <summary>F28: the places a keep is checked against (masked evidence only).</summary>
    public IReadOnlyList<string> KeepPlaces { get; } = RiskEngine.KeepPlaces(item);

    /// <summary>F28: the places a keep made now remembers, the copies folded out among them.</summary>
    public IReadOnlyList<string> KeepCover { get; } = RiskEngine.KeepCover(item);

    /// <summary>F28 review: the files a keep made now is about.</summary>
    public IReadOnlyList<string> KeepFiles { get; } = RiskEngine.KeepFiles(item);

    public Severity Severity { get; } = item.Severity;

    public string RuleId { get; } = item.RuleId;

    public string SeverityText { get; } = item.Severity.ToString();

    /// <summary>The level as the window says it (F6): High, Medium, or Note for Info.</summary>
    public string LevelText { get; } = Levels.Text(item.Severity);

    public string Glyph { get; } = item.Severity switch
    {
        Severity.High => "!!",
        Severity.Medium => "!",
        _ => "i",
    };

    public string Title { get; } = item.Title;

    /// <summary>A short line under the title in the list, such as "cloudflare skill".</summary>
    public string Subtitle { get; } = subtitle ?? ItemOrigin.Subtitles([item])[0];

    /// <summary>Which agent, and what kind of add-on, in plain words: "Claude Code plugin" (F6).</summary>
    public string Where { get; } = Levels.Where(item);

    /// <summary>F14 calm row: the level in words, then where it is and which agent ("High · Ravionix\.env · Files on this PC").</summary>
    public string RowLine => string.Join(" · ", new[] { KeptText, LevelText, Subtitle, Where }.Where(t => !string.IsNullOrEmpty(t)));

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{LevelText}: {Title}, {Subtitle}, {Where}" + (IsKept ? $". {KeptText}" : string.Empty);

    /// <summary>The one action on the Findings row (F6): Fix, Turn off, Show me how or Details.</summary>
    public string ActionLabel { get; internal set; } = "Details";

    public ICommand? ActionCommand { get; internal set; }

    public string WhatWeFound { get; } = item.WhatWeFound;

    /// <summary>The plain why. How sure the finding is lives in <see cref="MoreDetail"/> (F10, the reviewer on F9).</summary>
    public string WhyItMatters { get; } = item.WhyItMatters;

    public string WhatYouCanDo { get; } = item.WhatYouCanDo;

    /// <summary>Technical background for the details pane only (F7.1); the fix preview keeps to the plain why.</summary>
    public string MoreDetail { get; } = string.Join(" ", new[] { item.Background, item.Confidence == Confidence.Inferred ? "Likely: based on an undocumented file or a pattern, not a documented setting." : null }.Where(t => t is not null));

    public bool HasMoreDetail => MoreDetail.Length > 0;

    /// <summary>F9: a project folder's item without a one-click fix says why, so the missing button is explained.</summary>
    public string ProjectNote { get; } = item.Project is null || fix?.Plan is not null
        ? string.Empty
        : fix?.WhyNot ?? "There is no one-click fix for this in a project folder. Change the file by hand.";

    public bool HasProjectNote => ProjectNote.Length > 0;

    /// <summary>Backups and copies that hold the same thing, counted once here (F8.2a).</summary>
    public IReadOnlyList<string> CopyFolders { get; } = item.CopyFolders;

    public bool HasCopyFolders => CopyFolders.Count > 0;

    public string CopiesText => CopyFolders.Count == 1 ? "Also in 1 copy" : $"Also in {CopyFolders.Count} copies";

    /// <summary>F26: at most this many places are shown in the details; an item found in many folders says how many more.</summary>
    public const int MaxPlacesShown = 25;

    /// <summary>
    /// Where it was found. F26: an item collapsed from many folders lists the first <see cref="MaxPlacesShown"/> and then
    /// how many more; making hundreds of lines whenever the row is selected made the Findings tab slow to open.
    /// </summary>
    public IReadOnlyList<string> Places { get; } =
    [
        .. item.Sources.Take(MaxPlacesShown).Select(s => $"{s.Location}   ({s.Agent})"),
        .. item.Sources.Count > MaxPlacesShown ? [$"…and {item.Sources.Count - MaxPlacesShown} more places (every place is in the exported report)"] : Array.Empty<string>(),
    ];

    public string AlsoFound { get; } = string.Join("; ", item.AlsoFound);

    public bool HasAlsoFound => AlsoFound.Length > 0;

    public string CopyPath { get; } = item.CopyPath;

    /// <summary>Numbered steps to fix it by hand (F3). Every item has them; they never hold a full secret.</summary>
    public string GuidedText => _guide.Text;

    /// <summary>A setting name, command or ${VAR} to copy for the steps, when there is one.</summary>
    public string? GuidedCopy => _guide.CopyText;

    public bool HasGuidedCopy => GuidedCopy is not null;

    /// <summary>True when the item has a fix section: a one-click fix, or the reason there is none.</summary>
    public bool HasFixInfo { get; } = fix is not null;

    /// <summary>The before/after of the one-click fix, or why there is none.</summary>
    public string FixText { get; } = fix?.Plan?.Preview ?? fix?.WhyNot ?? string.Empty;

    /// <summary>True when "Fix this" can make the change shown in <see cref="FixText"/>.</summary>
    public bool HasOneClickFix => FixPlan is not null;

    internal FixPlan? FixPlan { get; } = fix?.Plan;

    internal RiskItem Item { get; } = item;
}

/// <summary>
/// One fix in the undo list on the History tab (F6): the plain title and the local time on the row, the
/// setting and file only in the details line.
/// </summary>
public sealed class FixRecordViewModel(FixRecord record, TimeZoneInfo zone, bool changedOutside = false)
{
    public Guid Id { get; } = record.Id;

    public string Title { get; } = record.Title;

    public string When { get; } = record.AppliedAt.ToOffset(zone.GetUtcOffset(record.AppliedAt)).ToString("g", CultureInfo.CurrentCulture);

    public string Detail { get; } = $"{record.SettingName} in {record.FilePath}";

    /// <summary>
    /// F9: a removed token can't be put back; F11: nor can a record changed outside AI Guard. The row says so instead of
    /// offering Undo.
    /// </summary>
    public bool CanUndo { get; } = record.Undoable && !changedOutside;

    /// <summary>F11: this record was changed outside AI Guard.</summary>
    public bool ChangedOutside { get; } = changedOutside;

    public bool CannotUndo => !CanUndo;

    public string AutomationName => $"{Title}, made {When}. {Detail}" + (ChangedOutside ? ". Changed outside AI Guard, so it can't be undone" : CanUndo ? string.Empty : ". Can't be undone");

    internal FixRecord Record { get; } = record;

    /// <summary>What screen readers and the list show for this row.</summary>
    public override string ToString() => AutomationName;
}

/// <summary>Level words and the plain "where" for a finding, shared by the Findings list and the fix preview.</summary>
internal static class Levels
{
    public static string Text(Severity severity) => severity switch
    {
        Severity.High => "High",
        Severity.Medium => "Medium",
        _ => "Note",
    };

    public static string Where(RiskItem item)
    {
        var agent = item.Sources.Count == 0 ? AgentKind.Workstation : item.Sources[0].Agent;
        var name = agent switch
        {
            AgentKind.Workstation => "Files on this PC",
            AgentKind.CrossAgent => "Several agents",
            _ => CrossAgentRules.Display(agent),
        };
        var origin = ItemOrigin.Of(item.CopyPath);
        return origin.Kind switch
        {
            OriginKind.Plugin => $"{name} plugin",
            OriginKind.Skill => $"{name} skill",
            OriginKind.Extension => $"{origin.Editor ?? name} extension",
            _ => name,
        };
    }
}
