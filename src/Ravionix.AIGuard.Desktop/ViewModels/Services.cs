using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Fix;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>Runs a scan of this PC. Called off the UI thread; must honour the token.</summary>
public interface IScanService
{
    ScanEnvironment Environment { get; }

    MachineScanResult Scan(CancellationToken cancellationToken);

    /// <summary>The same scan, reporting progress lines for the scan screen (F8 step 2). Fakes need not.</summary>
    MachineScanResult Scan(IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Scan(cancellationToken);

    /// <summary>
    /// F9: the scan again after a fix, reading every settings file again but using the last folder search instead
    /// of walking the drives. Fakes need not.
    /// </summary>
    MachineScanResult Rescan(ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Scan(progress, cancellationToken);

    /// <summary>
    /// F10: a Watch check. The agent settings again, for these project folders only (none: user-level settings and
    /// the other agents), skipping what Watch never compares. Fakes may run a full scan.
    /// </summary>
    MachineScanResult Check(IReadOnlyList<string> projectRoots, CancellationToken cancellationToken) => Scan(cancellationToken);

    /// <summary>
    /// F25: a Quick, Full or Custom scan. F25c: the drive search waits while <paramref name="pause"/> is paused. Fakes
    /// need not; theirs ignores the scope.
    /// </summary>
    MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Scan(progress, cancellationToken);

    /// <summary>F25: F9's re-read after a fix, keeping the scope so the results still say what was covered.</summary>
    MachineScanResult Rescan(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Rescan(search, progress, cancellationToken);

    /// <summary>
    /// F28 review: a scheduled Quick scan after a wider one: <paramref name="search"/> again at its own scope, with the
    /// folders the AI tools record now. One pass. Fakes need not.
    /// </summary>
    MachineScanResult RescanWithRecorded(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Rescan(scope, search, progress, cancellationToken);

    /// <summary>
    /// F28 review: a scheduled Full scan after a Custom one: this scan's walk, with <paramref name="join"/>'s folders read
    /// too. One pass. Fakes need not.
    /// </summary>
    MachineScanResult ScanJoined(ScanScope scope, ProjectSearchResult join, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) => Scan(scope, pause, progress, cancellationToken);

    /// <summary>F25: this PC's drives for "Where to search", read now. Slow drives take up to 2 s: call it off the window's thread.</summary>
    IReadOnlyList<ScanDrive> Drives() => Environment.SearchDrives;
}

/// <summary>F25c: whether the PC is running on its battery now, for "Pause scans on battery".</summary>
public interface IPowerSource
{
    bool OnBattery { get; }

    /// <summary>F28: Windows' battery saver is on (a scheduled scan waits). Fakes need not.</summary>
    bool SaverOn => false;

    /// <summary>Raised, from any thread, when the PC is plugged in or unplugged.</summary>
    event EventHandler? Changed;
}

/// <summary>A PC that is always plugged in: tests, and a window without a power source.</summary>
public sealed class PluggedIn : IPowerSource
{
    public bool OnBattery => false;

    public event EventHandler? Changed
    {
        add { }
        remove { }
    }
}

/// <summary>How an identity check ended.</summary>
public enum CheckOutcome
{
    NotConfirmed = 0,

    /// <summary>Windows Hello said it is the user.</summary>
    Confirmed = 1,

    /// <summary>Windows Hello is not there; the user typed the confirmation word.</summary>
    ConfirmedByTyping = 2,
}

/// <summary>
/// F11: asks the user to confirm it's them before anything that makes things less safe (undo a fix, keep a risk,
/// Watch off or paused, quit while watching, Start with Windows off, "Don't tell me about this again"). Safer actions
/// never ask. The real one is Windows Hello; tests use a fake.
/// </summary>
public interface IUserCheck
{
    Task<CheckOutcome> ConfirmAsync(string reason);

    Task<string> StatusAsync();

    /// <summary>F11.1: whether Windows Hello is set up and asked; otherwise the typed word, which an AI can type too.</summary>
    Task<bool> HelloReadyAsync() => Task.FromResult(false);
}

/// <summary>No check at all, for tests and for a window without protection.</summary>
public sealed class NoUserCheck : IUserCheck
{
    public Task<CheckOutcome> ConfirmAsync(string reason) => Task.FromResult(CheckOutcome.Confirmed);

    public Task<string> StatusAsync() => Task.FromResult("No identity check in this window.");
}

/// <summary>Puts text on the clipboard. Only ever given a file path, or (F27d) the mode lock's fixed text.</summary>
public interface IClipboardService
{
    void SetText(string text);
}

/// <summary>Asks the user where to save the report. Null when they cancel.</summary>
public interface ISaveFileService
{
    string? AskForHtmlPath(string suggestedFileName);
}

/// <summary>Opens a file's location in File Explorer, when that can be done safely. Otherwise says why.</summary>
public interface IFileLocationOpener
{
    (bool Opened, string? Reason) TryOpen(string path);
}

/// <summary>Writes the exported report to the path the user picked, after the export policy allowed it.</summary>
public interface IReportFileWriter
{
    void Write(string path, string text);
}

/// <summary>
/// "Fix this" (design note section 22): which items get a one-click fix, applying one after the user
/// confirms it, and undoing it. Only the desktop app has this; the scan itself stays read-only.
/// </summary>
public interface IFixService
{
    FixOffer? OfferFor(RiskItem item, MachineScanResult result);

    /// <summary>The opt-in hardening profile for this scan's user settings, or why there is nothing to add.</summary>
    FixOffer Hardening(MachineScanResult result, bool blockSkillShell);

    /// <summary>F27b: adding Live mode watch's hook to ~/.claude/settings.json. Fakes need not.</summary>
    FixOffer LiveModeOn(MachineScanResult result, string command) => FixOffer.No("Live mode watch isn't available here.");

    /// <summary>F27c: removing hooks that run another copy's helper, before this copy's are added. Fakes need not.</summary>
    FixOffer LiveModeRepoint(MachineScanResult result, string command) => FixOffer.No("Live mode watch isn't available here.");

    /// <summary>F27b: removing exactly AI Guard's hook from ~/.claude/settings.json. Fakes need not.</summary>
    FixOffer LiveModeOff(MachineScanResult result, string command) => FixOffer.No("Live mode watch isn't available here.");

    FixOutcome Apply(FixPlan plan);

    FixOutcome Undo(Guid id);

    /// <summary>Fixes that can still be undone, newest first.</summary>
    IReadOnlyList<FixRecord> Undoable();

    /// <summary>
    /// F11: whether the undo list still matches what AI Guard wrote. Fakes say it always does.
    /// </summary>
    JournalIntegrity Integrity() => JournalIntegrity.Ok;

    /// <summary>
    /// F11: the user has looked at a changed undo list. The changed records stay without Undo, and fixes can be made
    /// again. Only after the user confirms it's them.
    /// </summary>
    void AcceptChanges()
    {
    }
}

/// <summary>
/// F11: the undo list's integrity. <see cref="Changed"/> means it was changed outside the app (at <see cref="At"/>,
/// when the file says), and until the user has reviewed it no fix is made (it is read-only). <see cref="Untrusted"/>
/// are the records that lost their Undo.
/// </summary>
public sealed record JournalIntegrity(bool Changed, DateTimeOffset? At, IReadOnlySet<Guid> Untrusted)
{
    public static JournalIntegrity Ok { get; } = new(false, null, new HashSet<Guid>());
}

/// <summary>Asks the user a yes/no question. Every fix and every undo is confirmed first.</summary>
public interface IConfirmService
{
    bool Confirm(string title, string message);

    /// <summary>
    /// The fix preview (F6): the whole change, then Apply fix or Cancel. Without a richer dialog it is the
    /// plain yes/no confirmation with the same text the window has always shown.
    /// </summary>
    bool ConfirmFix(FixPreviewViewModel preview) => Confirm(preview?.Title ?? string.Empty, preview?.Message ?? string.Empty);

    /// <summary>F28: the "Apply all the rest" list, every change with its tick. Without the screen, the whole list as text.</summary>
    bool ConfirmBatch(BatchFixViewModel batch) => Confirm(batch?.Title ?? string.Empty, batch?.Message ?? string.Empty);
}
