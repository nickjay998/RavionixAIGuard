using System.Windows.Input;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>
/// The "See all permissions" page (F8.3): one place for everything an agent may do in one folder, or in its main
/// settings. The actions are Open file (the safe opener, file selected in File Explorer), Copy (the masked text
/// only) and, F9, "Remove this rule…" where the app has a removal for that entry, through the usual preview.
/// </summary>
public sealed class PermissionPageViewModel(PermissionPage page, Func<string, ICommand> openFile, Func<string, ICommand> copy, Func<string, string, ICommand?>? remove = null)
{
    public string Title { get; } = page.Title;

    public string Path { get; } = page.Path ?? string.Empty;

    public bool HasPath => Path.Length > 0;

    /// <summary>The header pill's colour, read by the LevelChip style.</summary>
    public AgentLevel Tone { get; } = page.Level;

    public string Text { get; } = page.LevelText;

    public string Why { get; } = page.Why;

    public string CopyText { get; } = page.CopyOf is null ? string.Empty : $"Copy of {page.CopyOf}";

    public bool IsCopy => CopyText.Length > 0;

    public string CopiesText { get; } = page.Copies.Count switch
    {
        0 => string.Empty,
        1 => $"Also in 1 copy: {page.Copies[0]}",
        _ => $"Also in {page.Copies.Count} copies: {string.Join("; ", page.Copies)}",
    };

    public bool HasCopies => CopiesText.Length > 0;

    public string TrustNote { get; } = page.TrustNote ?? string.Empty;

    public bool HasTrustNote => TrustNote.Length > 0;

    public IReadOnlyList<PermissionSectionViewModel> Sections { get; } = [.. page.Sections.Select(s => new PermissionSectionViewModel(s, openFile, copy, remove))];

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => $"All permissions: {Title}. {Text}. {Why}";
}

public sealed class PermissionSectionViewModel(PermissionSection section, Func<string, ICommand> openFile, Func<string, ICommand> copy, Func<string, string, ICommand?>? remove = null)
{
    public string Heading { get; } = section.Heading;

    public string Note { get; } = section.Note ?? string.Empty;

    public bool HasNote => Note.Length > 0;

    public IReadOnlyList<PermissionLineViewModel> Lines { get; } = [.. section.Lines.Select(l => new PermissionLineViewModel(l, openFile, copy, remove))];

    /// <summary>"None" where the absence means something (Blocked: None).</summary>
    public string EmptyText { get; } = section.Lines.Count == 0 ? section.EmptyText ?? string.Empty : string.Empty;

    public bool IsEmpty => EmptyText.Length > 0;
}

/// <summary>One rule or fact. Its text is masked in Core before it gets here; Copy copies that same masked text.</summary>
public sealed class PermissionLineViewModel(PermissionLine line, Func<string, ICommand> openFile, Func<string, ICommand> copy, Func<string, string, ICommand?>? remove = null)
{
    public string Text { get; } = line.Text;

    public string Source { get; } = line.Source ?? string.Empty;

    public bool HasSource => Source.Length > 0;

    public string Note { get; } = line.Note ?? string.Empty;

    public bool HasNote => Note.Length > 0;

    public bool Struck { get; } = line.Struck;

    public bool ContainsToken { get; } = line.ContainsToken;

    /// <summary>The colour of the marker before the line, read by the LevelBar style.</summary>
    public AgentLevel Level { get; } = line.Tone;

    public ICommand? OpenFileCommand { get; } = line.FilePath is { } path ? openFile(path) : null;

    public bool HasOpenFile => OpenFileCommand is not null;

    public ICommand CopyCommand { get; } = copy(line.Text);

    /// <summary>F9: "Remove this rule…", only where the app has a removal for exactly this entry in this file.</summary>
    public ICommand? RemoveCommand { get; } = line.FilePath is { } file && line.Key is { } key ? remove?.Invoke(file, key) : null;

    public bool HasRemove => RemoveCommand is not null;

    /// <summary>F18: a list row is read out by its words, never by its type name.</summary>
    public override string ToString() => AutomationName;

    public string AutomationName => Text
        + (Struck ? ". Not in force" : string.Empty)
        + (HasNote ? $". {Note}" : string.Empty)
        + (ContainsToken ? ". Contains a saved token, hidden" : string.Empty)
        + (HasSource ? $". {Source}" : string.Empty);
}
