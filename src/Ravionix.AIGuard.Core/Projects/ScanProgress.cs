using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.Projects;

/// <summary>
/// A report for the scan screen. <see cref="Text"/> is the line it always had ("Searching D:\… · 42 project folders
/// found"); F17 adds what the full-screen scan view shows: which stage is running or finished and with how many
/// findings, an AI tool that was found, a finding's (already masked) title, and at the end the results' own totals.
/// Plain data, no UI types.
/// </summary>
public sealed record ScanProgress(string Text)
{
    public ScanStage? Stage { get; init; }

    public StageState? State { get; init; }

    /// <summary>
    /// With <see cref="StageState.Done"/> or <see cref="StageState.StoppedEarly"/>: the stage's final count, never
    /// changed afterwards. Project folders found for <see cref="ScanStage.ProjectFolders"/>, else items to check (Medium
    /// and up), counted as the results page counts them (F26).
    /// </summary>
    public int? Count { get; init; }

    /// <summary>F26: with a stage's final count, its items that are only good to know (Info).</summary>
    public int? GoodToKnow { get; init; }

    /// <summary>An installed AI tool the scan identified, by its display name.</summary>
    public string? Tool { get; init; }

    /// <summary>A finding as the results page shows it: its masked title and severity. Never evidence or a secret.</summary>
    public FoundItem? Found { get; init; }

    /// <summary>On the last report: the results' own totals, after duplicates are merged.</summary>
    public SeverityTotals? Totals { get; init; }
}

/// <summary>
/// The stages of a full scan, in the order MachineScanner.Scan runs them. Leaked keys counts every key found in
/// AI tools' settings and in plain files: they are put together only after the files are read.
/// </summary>
public enum ScanStage
{
    ProjectFolders = 1,
    ClaudeCode,
    OtherApps,
    Account,
    ToolServers,
    AddOns,
    FakeApps,
    LeakedKeys,
    ReadableKeys,
}

public enum StageState
{
    Running,
    Done,

    /// <summary>The scan's time or file ceiling was reached during the stage; its count is what it found until then.</summary>
    StoppedEarly,

    /// <summary>Not run: the ceiling was reached before it, or this kind of scan does not include it.</summary>
    Skipped,
}

public sealed record FoundItem(string Title, Severity Severity);

public sealed record SeverityTotals(int High, int Medium, int Info);
