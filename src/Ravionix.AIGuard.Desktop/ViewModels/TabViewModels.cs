using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// One row of the Agents tab (M6e F5; called Permissions until F6). The only action a row can offer is an existing one-click fix
/// (A1 bypass to default, A2 bring back the bypass warning), which goes through the same preview and
/// confirmation as "Fix this" on the Problems tab. No other permission can be edited here.
/// </summary>
public sealed class PermissionRowViewModel(PermissionRow row, ItemViewModel? fix, ItemViewModel? problem, ICommand? fixCommand, ICommand? showCommand)
{
    public string Label { get; } = row.Label;

    public string StateText { get; } = row.State switch
    {
        PermissionState.Allow => "Allow",
        PermissionState.Ask => "Ask",
        PermissionState.Deny => "Deny",
        _ => "Not set",
    };

    public string Answer { get; } = row.Answer;

    public string Detail { get; } = row.Detail;

    public string Source { get; } = "From: " + row.Source;

    public bool HasFix => fix is not null;

    public string FixLabel { get; } = fix?.FixPlan?.Title ?? string.Empty;

    public ICommand? FixCommand { get; } = fixCommand;

    public bool HasProblem => Problem is not null;

    public ICommand? ShowCommand { get; } = showCommand;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Label}: {StateText}, {Answer}. {Detail} {Source}" + (HasProblem ? " There is a finding about this on the Findings tab." : string.Empty);

    internal string Id { get; } = row.Id;

    internal ItemViewModel? Problem { get; } = problem;
}

/// <summary>One entry of the legend on the Agents tab: the level's colour and its words.</summary>
public sealed class LevelLegendViewModel(AgentLevel level)
{
    public AgentLevel Level { get; } = level;

    public string Text { get; } = AgentLevels.Label(level);

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => Text;
}

/// <summary>
/// One agent card on the Agents tab (F7): its level as a coloured bar, a meter and, always, in words; why;
/// a few chips; and "Make it safer" only where an existing one-click fix lowers the level, through the
/// same preview and confirmation as everywhere else. F8.1: the second line is where the program is, with the
/// path shortened in the middle, the full path and the kind in its tooltip, and "Open folder" under it.
/// </summary>
public sealed class AgentCardViewModel(AgentCard card, ICommand? fixCommand, Func<string, ICommand>? openFolder = null, Func<string?, ICommand>? seeAll = null) : INotifyPropertyChanged
{
    /// <summary>Folders shown before "Show all" (F8 step 2).</summary>
    public const int FoldersShown = 5;

    private bool _showAllFolders;

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>The longest path shown on the card; the rest is in the tooltip.</summary>
    public const int MaxPathChars = 40;

    public AgentKind Agent { get; } = card.Agent;

    public string Name { get; } = card.Name;

    public string Kind { get; } = card.Kind;

    public AgentLevel Level { get; } = card.Level;

    public string LevelText { get; } = card.LevelText;

    public string Why { get; } = card.Why;

    public IReadOnlyList<AgentChip> Chips { get; } = card.Chips;

    public string Note { get; } = card.Note ?? string.Empty;

    public bool HasNote => Note.Length > 0;

    /// <summary>F14 calm: one short sentence for the list card and the details header.</summary>
    public string Brief { get; } = card.Brief ?? FirstSentence(card.Why);

    /// <summary>F14 calm: at most two chips on the list card, the ones that need attention first.</summary>
    public IReadOnlyList<AgentChip> ListChips { get; } = card.ListChips
        ?? [.. card.Chips.OrderByDescending(c => c.Tone is AgentLevel.FullControl ? 2 : c.Tone is AgentLevel.ALotOfFreedom ? 1 : 0).Take(2)];

    /// <summary>F14: the rest of why and the note, as a muted paragraph under the details header.</summary>
    public string MoreText { get; } = string.Join(" ", new[]
    {
        card.Brief is null ? card.Why[FirstSentence(card.Why).Length..].Trim() : card.Why,
        card.Note,
    }.Where(t => !string.IsNullOrWhiteSpace(t)));

    public bool HasMoreText => MoreText.Length > 0;

    /// <summary>F14: the install line on one line for the list card, shortened in the middle; the full one is the tooltip.</summary>
    public string InstallShort => InstallLine.Length <= 46 ? InstallLine : PathText.Middle(InstallLine, 46);

    /// <summary>The first sentence: up to the first ". " (or all of it).</summary>
    internal static string FirstSentence(string text)
    {
        var end = text.IndexOf(". ", StringComparison.Ordinal);
        return end < 0 ? text : text[..(end + 1)];
    }

    /// <summary>"Installed at ... · v..." or "Not installed. Only old settings left at ..." (F8).</summary>
    public string InstallText { get; } = card.InstallText;

    public bool HasInstallText => InstallText.Length > 0;

    /// <summary>Only old settings are left; not counted as an agent on this PC.</summary>
    public bool NotInstalled { get; } = card.NotInstalled;

    /// <summary>
    /// The second line (F8.1): "C:\Users\…\bin\claude.exe · v2.1.304", or "Only old settings left at …". The kind
    /// ("Command-line agent") when the scan did not look for the program.
    /// </summary>
    public string InstallLine { get; } = card.Install switch
    {
        { State: InstallState.SettingsOnly, Path: { } path } => $"Only old settings left at {PathText.Middle(path, MaxPathChars)}",
        { State: InstallState.Installed } i => string.Join(" · ", new[]
        {
            i.Path is null ? "Installed" : PathText.Middle(i.Path, MaxPathChars),
            i.Version is null ? null : $"v{i.Version}",
            i.Detail,
        }.Where(t => t is not null)),
        _ => card.Kind,
    };

    /// <summary>The full line and the kind of agent, for the tooltip.</summary>
    public string InstallToolTip => HasInstallText ? $"{InstallText}\n{Kind}" : Kind;

    /// <summary>"Open folder" shows only for a real local path; it selects the item in File Explorer.</summary>
    public bool HasOpenFolder => OpenFolderCommand is not null;

    public ICommand? OpenFolderCommand { get; } = card.Install?.Path is { } folder && System.IO.Path.IsPathFullyQualified(folder) ? openFolder?.Invoke(folder) : null;

    /// <summary>"Also found at …" when the folder search found the program in other places too.</summary>
    public string AlsoAtText { get; } = card.Install?.AlsoAt switch
    {
        null or { Count: 0 } => string.Empty,
        { Count: 1 } also => $"Also found at {also[0]}",
        { } also => $"Also found at {also[0]} and {also.Count - 1} more places",
    };

    public bool HasAlsoAt => AlsoAtText.Length > 0;

    /// <summary>Every folder it is set up in, worst first (F8 step 2).</summary>
    public IReadOnlyList<AgentFolderViewModel> Folders { get; } = [.. card.Folders.Select(f => new AgentFolderViewModel(f, openFolder?.Invoke(f.Path), seeAll, card.Agent == AgentKind.WindowsAccount ? "How to close it" : "See all permissions"))];

    /// <summary>"See all permissions" for the main settings (F8.3).</summary>
    public ICommand? SeeAllCommand { get; } = seeAll?.Invoke(null);

    /// <summary>F12: the Your Windows account card, which has no permissions of its own but a "How to".</summary>
    public bool IsAccount { get; } = card.Agent == AgentKind.WindowsAccount;

    /// <summary>"See all permissions" on an agent; "How to" on the account card.</summary>
    public bool ShowSeeAll => HasSeeAll && !IsAccount;

    public bool ShowHowTo => HasSeeAll && IsAccount;

    public bool HasSeeAll => SeeAllCommand is not null;

    public bool HasFolders => Folders.Count > 0;

    public string FoldersHeader
    {
        get
        {
            if (IsAccount)
            {
                return Folders.Count == 1 ? "1 folder open to every account" : $"{Folders.Count} folders open to every account";
            }

            var copies = Folders.Sum(f => f.Copies.Count);
            var folders = Folders.Count == 1 ? "Set up in 1 folder" : $"Set up in {Folders.Count} folders";
            return copies switch
            {
                0 => folders,
                1 => $"{folders}, plus 1 copy",
                _ => $"{folders}, plus {copies} copies",
            };
        }
    }

    /// <summary>The first five, or all of them once asked for. The choice is per card and lasts until the next scan.</summary>
    public IReadOnlyList<AgentFolderViewModel> VisibleFolders => _showAllFolders ? Folders : [.. Folders.Take(FoldersShown)];

    public bool HasMoreFolders => Folders.Count > FoldersShown;

    public bool ShowAllFolders
    {
        get => _showAllFolders;
        set
        {
            if (_showAllFolders == value)
            {
                return;
            }

            _showAllFolders = value;
            Changed();
            Changed(nameof(VisibleFolders));
            Changed(nameof(ShowAllText));
        }
    }

    public string ShowAllText => _showAllFolders ? "Show fewer" : $"Show all {Folders.Count}";

    /// <summary>"Orange because of E:\AI-PROJECTS\ShopFront" when a folder sets the card's colour.</summary>
    public string WorstBecause { get; } = card.WorstBecause ?? string.Empty;

    public bool HasWorstBecause => WorstBecause.Length > 0;

    /// <summary>
    /// F8.5: the list card's last line, "Set up in 46 folders · 2 with a lot of freedom"; the folders themselves
    /// are in the agent's details. Empty for an agent with no project folders.
    /// </summary>
    public string SummaryLine
    {
        get
        {
            if (!HasFolders)
            {
                return string.Empty;
            }

            if (IsAccount)
            {
                return FoldersHeader;
            }

            var parts = new List<string> { Folders.Count == 1 ? "Set up in 1 folder" : $"Set up in {Folders.Count} folders" };
            var full = Folders.Count(f => f.Tone == AgentLevel.FullControl);
            var alot = Folders.Count(f => f.Tone == AgentLevel.ALotOfFreedom);
            if (full > 0)
            {
                parts.Add($"{full} with full control");
            }

            if (alot > 0)
            {
                parts.Add($"{alot} with a lot of freedom");
            }

            return string.Join(" · ", parts);
        }
    }

    public bool HasSummaryLine => SummaryLine.Length > 0;

    /// <summary>F8.5: the whole list card is a button to the agent's details; set by the window's model.</summary>
    public ICommand? OpenDetailsCommand { get; internal set; }

    /// <summary>The list card's name for screen readers: "Claude Code, Full control, why. Open details".</summary>
    public string OpenDetailsName => $"{Name}, {LevelText}, {Why.TrimEnd('.')}. Open details";

    private void Changed([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    /// <summary>The two letters in the card's badge.</summary>
    public string Initials { get; } = card.Agent switch
    {
        AgentKind.ClaudeCode => "CC",
        AgentKind.ClaudeDesktop => "CD",
        AgentKind.Cursor => "Cu",
        AgentKind.VsCodeCopilot => "VS",
        AgentKind.CopilotCli => "GH",
        AgentKind.Codex => "Cx",
        AgentKind.GeminiCli => "Gm",
        AgentKind.Windsurf => "Ws",
        AgentKind.Cline => "Cl",
        AgentKind.RooCode => "Ro",
        AgentKind.OpenClaw => "OC",
        AgentKind.LmStudio => "LM",
        AgentKind.JetBrains => "JB",
        AgentKind.WindowsAccount => "PC",
        _ => "Co",
    };

    /// <summary>Four segments, filled up to the level (green one, red four); none for "Can't tell", which is drawn dashed.</summary>
    public IReadOnlyList<bool> Meter { get; } = [.. Enumerable.Range(0, 4).Select(i => i < (int)card.Level)];

    public bool HasFix => FixCommand is not null;

    public string FixLabel { get; } = "Make it safer";

    public ICommand? FixCommand { get; } = fixCommand;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Name}: "
        + (NotInstalled ? string.Empty : $"{LevelText}. ")
        + (HasInstallText ? $"{InstallText}. " : string.Empty)
        + Why
        + (Chips.Count > 0 ? $" {string.Join(". ", Chips.Select(c => c.Text))}." : string.Empty)
        + (HasNote ? $" {Note}" : string.Empty)
        + (HasWorstBecause ? $" {WorstBecause}." : string.Empty)
        + (HasFolders ? $" {FoldersHeader}." : string.Empty)
        + (HasFix ? " Make it safer shows a one-click fix." : string.Empty);
}

/// <summary>
/// One folder on an agent card (F8 step 2): where, the level the agent really has there, one plain why, and
/// whether it is a copy of another folder. "Open folder" only shows it in File Explorer.
/// </summary>
public sealed class AgentFolderViewModel(AgentFolder folder, ICommand? openFolder, Func<string?, ICommand>? seeAll = null, string seeAllText = "See all permissions") : INotifyPropertyChanged
{
    private bool _showCopies;

    public event PropertyChangedEventHandler? PropertyChanged;

    public string Path { get; } = folder.Path;

    /// <summary>Shortened in the middle for the card; the full path is the tooltip.</summary>
    public string ShortPath { get; } = PathText.Middle(folder.Path, 64);

    /// <summary>The pill's colour, read by the LevelChip style: what the folder adds, or neutral (F8.2a).</summary>
    public AgentLevel Tone { get; } = folder.PillLevel;

    /// <summary>F14: the same level for the folder row's meter and its coloured words.</summary>
    public AgentLevel Level => Tone;

    /// <summary>F14: an agent's folder shows the meter; a folder open to every account (F12) is not an agent's level.</summary>
    public bool ShowMeter { get; } = folder.PillOverride is null;

    /// <summary>The pill's words: what the folder adds, or "Nothing extra".</summary>
    public string Text { get; } = folder.PillText;

    /// <summary>Backups and copies of this folder, behind "Also in N copies" (F8.2a), each with its own page (F8.3).</summary>
    public IReadOnlyList<AgentCopyViewModel> Copies { get; } = [.. folder.Copies.Select(c => new AgentCopyViewModel(c, seeAll?.Invoke(c)))];

    /// <summary>"See all permissions" for this folder (F8.3).</summary>
    public ICommand? SeeAllCommand { get; } = seeAll?.Invoke(folder.Path);

    public bool HasSeeAll => SeeAllCommand is not null;

    /// <summary>"See all permissions", or "How to close it" on the Your Windows account card (F12).</summary>
    public string SeeAllText { get; } = seeAllText;

    public bool HasCopies => Copies.Count > 0;

    public string CopiesText => Copies.Count == 1 ? "Also in 1 copy" : $"Also in {Copies.Count} copies";

    public bool ShowCopies
    {
        get => _showCopies;
        set
        {
            if (_showCopies != value)
            {
                _showCopies = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(ShowCopies)));
            }
        }
    }

    public string Why { get; } = folder.Why;

    public string CopyText { get; } = folder.CopyOf is null ? string.Empty : $"Copy of {folder.CopyOf}";

    public bool IsCopy => CopyText.Length > 0;

    public ICommand? OpenFolderCommand { get; } = System.IO.Path.IsPathFullyQualified(folder.Path) ? openFolder : null;

    public bool HasOpenFolder => OpenFolderCommand is not null;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Path}: {Text}. {Why}" + (IsCopy ? $" {CopyText}." : string.Empty) + (HasCopies ? $" {CopiesText}." : string.Empty);
}

/// <summary>A finding about one agent, in its details (F8.5); its button goes to the finding on the Findings tab.</summary>
public sealed class AgentFindingViewModel(ItemViewModel item, ICommand show)
{
    public ItemViewModel Item { get; } = item;

    public ICommand ShowCommand { get; } = show;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Item.LevelText}: {Item.Title}. {Item.Subtitle}";
}

/// <summary>An AI tool found by its install marker but not checked yet (F8 step 3).</summary>
public sealed class OtherAiToolViewModel(string name, string path)
{
    public string Name { get; } = name;

    public string Path { get; } = path;

    public string Line => $"{Name} · {Path}";

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Name}, found at {Path}, not checked yet";
}

/// <summary>A backup or copy under its original's row, with its own "See all permissions" (F8.3).</summary>
public sealed class AgentCopyViewModel(string path, ICommand? seeAll)
{
    public string Path { get; } = path;

    public ICommand? SeeAllCommand { get; } = seeAll;

    public bool HasSeeAll => SeeAllCommand is not null;

    public override string ToString() => Path;
}

/// <summary>The permission rows for one agent.</summary>
public sealed class AgentPermissionsViewModel(string name, string? note, IReadOnlyList<PermissionRowViewModel> rows)
{
    public string Name { get; } = name;

    public string Note { get; } = note ?? string.Empty;

    public bool HasNote => Note.Length > 0;

    public IReadOnlyList<PermissionRowViewModel> Rows { get; } = rows;

    /// <summary>The Harden button sits with Claude Code only.</summary>
    public bool IsClaudeCode => Name == "Claude Code";
}

/// <summary>
/// One add-on on the Add-ons tab. "Turn off" exists only where a one-click fix exists (A3 a plugin in your
/// own settings, A4 a project MCP server in an existing settings.local.json); turning it back on is only
/// ever the Undo of that fix. Everything else gets the steps to do it by hand.
/// </summary>
public sealed class AddOnViewModel(AddOnEntry entry, IReadOnlyList<ItemViewModel> problems, ItemViewModel? turnOff, ICommand? turnOffCommand, ICommand showCommand)
{
    public string AgentName { get; } = entry.AgentName;

    public string Type { get; } = entry.Type;

    public string Name { get; } = entry.Name;

    public string Source { get; } = entry.Source;

    public string Status { get; } = entry.Status;

    public string Path { get; } = entry.Path;

    public int ProblemCount => Problems.Count;

    public bool HasProblems => Problems.Count > 0;

    /// <summary>The warning badge, spelled out: "! 2 problems".</summary>
    public string Badge => Problems.Count switch
    {
        0 => string.Empty,
        1 => Problems[0].Severity >= Core.Findings.Severity.Medium ? "! 1 problem" : "i 1 note",
        _ => Problems.Any(p => p.Severity >= Core.Findings.Severity.Medium) ? $"! {Problems.Count} problems" : $"i {Problems.Count} notes",
    };

    public IReadOnlyList<string> ProblemTitles { get; } = [.. problems
        .GroupBy(p => $"{p.SeverityText}: {p.Title}", StringComparer.Ordinal)
        .Select(g => g.Count() > 1 ? $"{g.Key} ({g.Count()})" : g.Key)];

    public bool CanTurnOff => turnOff is not null;

    public string TurnOffText { get; } = turnOff?.FixPlan?.Preview ?? string.Empty;

    public ICommand? TurnOffCommand { get; } = turnOffCommand;

    public ICommand ShowCommand { get; } = showCommand;

    /// <summary>How to turn it off when this app cannot, or how to turn it back on.</summary>
    public string HowTo { get; } = turnOff is not null
        ? "Turning it off adds one line to your settings, shown before anything changes. To turn it back on, undo that fix on the History tab."
        : (entry.Type, entry.Source) switch
        {
            ("Plugin", _) => "To turn it off, run /plugin in Claude Code, open the Installed tab, select it and choose Disable.",
            ("Tool server", var s) when s.Contains("~/.claude.json", StringComparison.Ordinal) => "This server is in ~/.claude.json, which this app never edits. In Claude Code, run /mcp and turn it off there.",
            ("Tool server", _) when entry.Agent != Core.Findings.AgentKind.ClaudeCode => $"To turn it off, remove it from {entry.AgentName}'s settings, or turn it off in {entry.AgentName}.",
            ("Tool server", _) => "To turn it off, follow the steps for it on the Findings tab, or turn it off with /mcp in Claude Code.",
            ("Extension", _) => $"To remove it, open the Extensions view in {entry.AgentName}, find it and choose Uninstall.",
            ("Skill", var s) when s.StartsWith("From the", StringComparison.Ordinal) => "It comes with a plugin: turn the plugin off to turn it off.",
            ("Skill", _) => "To remove it, delete its folder.",
            ("Automatic programs", var s) when s.StartsWith("From the", StringComparison.Ordinal) => "They come with a plugin: turn the plugin off to turn them off.",
            _ => "To change it, follow the steps on the Findings tab.",
        };

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{Type} {Name}, {Status}, {Source}" + (HasProblems ? $", {Badge.TrimStart('!', 'i', ' ')}" : string.Empty);

    internal AddOnEntry Entry { get; } = entry;

    internal IReadOnlyList<ItemViewModel> Problems { get; } = problems;
}

/// <summary>
/// One of the "Top things to do" on the Overview tab. <see cref="ShowCommand"/> goes to where it can be dealt
/// with; the button (F6) runs <see cref="ActionCommand"/>: Fix (the preview for a single one-click fix),
/// Review N (the add-ons or agent it is about) or Show me how (the finding with its steps).
/// </summary>
public sealed class TopActionViewModel(string text, string subtitle, string where, ICommand showCommand, Core.Findings.Severity severity, string actionLabel, ICommand actionCommand)
{
    public string Text { get; } = text;

    public string LevelText { get; } = Levels.Text(severity);

    public Core.Findings.Severity Severity { get; } = severity;

    public string ActionLabel { get; } = actionLabel;

    public ICommand ActionCommand { get; } = actionCommand;

    public string Subtitle { get; } = subtitle;

    /// <summary>F14: the level in words before where it is, under the title ("High · E:\AI-PROJECTS\ShopFront").</summary>
    public string LevelLine => Subtitle.Length == 0 ? LevelText : $"{LevelText} · {Subtitle}";

    /// <summary>Which tab the button goes to, as text: "Add-ons tab".</summary>
    public string Where { get; } = where;

    public ICommand ShowCommand { get; } = showCommand;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"{LevelText}: {Text}. {Subtitle}. {ActionLabel}.";
}
