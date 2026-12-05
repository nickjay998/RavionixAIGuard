using System.IO;
using System.Text;
using System.Windows;
using Microsoft.Win32;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Desktop.ViewModels;
using Ravionix.AIGuard.Fix;
using Ravionix.AIGuard.Native;

namespace Ravionix.AIGuard.Desktop;

/// <summary>Scans this PC as the signed-in user, read-only.</summary>
public sealed class ThisPcScanService : IScanService
{
    public ScanEnvironment Environment { get; } = ScanEnvironment.FromCurrentUser() with { OwnHookCommand = Watch.LiveModeHook.Command };

    /// <summary>F27b: Live mode watch is on, so the scan reports its hook missing or settings that stop it.</summary>
    public bool LiveModeOn { get; set; }

    /// <summary>F27d: "Watch the lock" is on, so the scan reports the mode lock no longer being in force.</summary>
    public bool ModeLockWatched { get; set; }

    private ScanEnvironment Live => Environment with { LiveModeOn = LiveModeOn, ModeLockWatched = ModeLockWatched };

    public MachineScanResult Scan(CancellationToken cancellationToken) => Scan(null, cancellationToken);

    /// <summary>F8 step 2: the scan searches the fixed drives for every folder an agent is set up in.</summary>
    public MachineScanResult Scan(IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        ThisPc.Scan(Live, new MachineScanRequest { FindProjects = true, Progress = progress, OwnCopy = Own }, cancellationToken);

    /// <summary>F23: this copy of AI Guard, so the fake-app check knows it from a copy that only uses the name.</summary>
    public static Core.FakeApps.OwnCopy Own { get; } = new(
        AppContext.BaseDirectory,
        new AIGuard.Protection.WindowsPackageFacts().FamilyName,
        !AIGuard.Protection.PackageIdentity.Exists(),
        AIGuard.Protection.ExpectedPackage.FamilyNames);

    /// <summary>F9: after a fix, every settings file is read again; the drives are not searched again.</summary>
    public MachineScanResult Rescan(ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        ThisPc.Scan(Live, new MachineScanRequest { FindProjects = true, ReuseSearch = search, Progress = progress, OwnCopy = Own }, cancellationToken);

    /// <summary>F10: Watch mode's check: only the changed folders' settings and the user-level ones; no drive search.</summary>
    public MachineScanResult Check(IReadOnlyList<string> projectRoots, CancellationToken cancellationToken) =>
        ThisPc.Scan(Live, new MachineScanRequest { ProjectRoots = projectRoots, SettingsOnly = true }, cancellationToken);

    /// <summary>
    /// F25: a Quick, Full or Custom scan, with the drives and cloud folders as they are now. F25c: on its own dedicated
    /// below-normal thread (and the drive search on one per drive), so the PC stays responsive. F25d: processor priority
    /// only; disk reads run at normal priority, so a busy disk never makes a scan crawl.
    /// </summary>
    public MachineScanResult Scan(ScanScope scope, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        ScanThreads.Run(() => ThisPc.Scan(Now(), new MachineScanRequest { Scope = scope, Pause = pause, OwnThreads = true, Progress = progress, OwnCopy = Own }, cancellationToken), "AI Guard scan");

    public MachineScanResult Rescan(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        ScanThreads.Run(() => ThisPc.Scan(Now(), new MachineScanRequest { Scope = scope, ReuseSearch = search, OwnThreads = true, Progress = progress, OwnCopy = Own }, cancellationToken), "AI Guard scan");

    public MachineScanResult RescanWithRecorded(ScanScope scope, ProjectSearchResult search, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        ScanThreads.Run(() => ThisPc.Scan(Now(), new MachineScanRequest { Scope = scope, ReuseSearch = search, AddRecorded = true, OwnThreads = true, Progress = progress, OwnCopy = Own }, cancellationToken), "AI Guard scan");

    public MachineScanResult ScanJoined(ScanScope scope, ProjectSearchResult join, ScanPause? pause, IProgress<ScanProgress>? progress, CancellationToken cancellationToken) =>
        ScanThreads.Run(() => ThisPc.Scan(Now(), new MachineScanRequest { Scope = scope, JoinSearch = join, Pause = pause, OwnThreads = true, Progress = progress, OwnCopy = Own }, cancellationToken), "AI Guard scan");

    public IReadOnlyList<ScanDrive> Drives() => ScanEnvironment.CurrentDrives();

    /// <summary>F25: the drives read now (a USB drive plugged in since start is there), and every cloud sync root.</summary>
    private ScanEnvironment Now() => Live with
    {
        Drives = ScanEnvironment.CurrentDrives(),
        CloudRoots = [.. Environment.CloudRoots.Concat(SyncRoots.Paths(SyncRoots.Read())).Distinct(StringComparer.OrdinalIgnoreCase)],
    };
}

/// <summary>
/// F25 (Advisor, owner-approved 2026-10-29): the folders cloud services keep in sync on this PC (OneDrive, Dropbox,
/// Google Drive in mirror mode, iCloud), from Windows' list of sync roots, so a cloud folder is known by its path before
/// anything inside it is touched. Only each root's folder path is used. Its Id, which often holds the account, a SID or
/// an email address, is never kept, logged, shown or exported. Enumeration only; on any failure the list is empty and
/// the walk's link rule still passes over the service's folders.
/// </summary>
public static class SyncRoots
{
    /// <summary>What Windows says about one sync root. The Id is here only so a test can show it never goes further.</summary>
    public sealed record Facts(string? Path, string? Id);

    public static IReadOnlyList<Facts> Read()
    {
        try
        {
            return [.. Windows.Storage.Provider.StorageProviderSyncRootManager.GetCurrentSyncRoots().Select(r => new Facts(r.Path?.Path, null))];
        }
#pragma warning disable CA1031 // Any failure (no shell, an unpackaged process, a provider's error) means no extra roots.
        catch (Exception)
#pragma warning restore CA1031
        {
            return [];
        }
    }

    /// <summary>The roots' full folder paths. Nothing else from <see cref="Facts"/> is passed on.</summary>
    public static IReadOnlyList<string> Paths(IEnumerable<Facts> roots)
    {
        ArgumentNullException.ThrowIfNull(roots);
        return [.. roots.Select(r => r.Path).OfType<string>().Where(p => p.Length <= 1024 && Path.IsPathFullyQualified(p)).Distinct(StringComparer.OrdinalIgnoreCase)];
    }
}

/// <summary>
/// F25c: whether the PC runs on its battery, from Windows' power manager (a managed WinRT API, no native call). A PC
/// without a battery is never on battery. Any failure reads as plugged in, so a scan is never paused by mistake.
/// </summary>
public sealed class WindowsPowerSource : IPowerSource
{
    public bool OnBattery
    {
        get
        {
            try
            {
                return Windows.System.Power.PowerManager.BatteryStatus == Windows.System.Power.BatteryStatus.Discharging;
            }
#pragma warning disable CA1031 // No power information: treated as plugged in.
            catch (Exception)
#pragma warning restore CA1031
            {
                return false;
            }
        }
    }

    /// <summary>F28: Windows' battery saver, from the same power manager. Any failure reads as off.</summary>
    public bool SaverOn
    {
        get
        {
            try
            {
                return Windows.System.Power.PowerManager.EnergySaverStatus == Windows.System.Power.EnergySaverStatus.On;
            }
#pragma warning disable CA1031 // No power information: treated as off.
            catch (Exception)
#pragma warning restore CA1031
            {
                return false;
            }
        }
    }

    public event EventHandler? Changed
    {
        add
        {
            // Windows is asked once, when the first listener comes, and let go when the last one leaves.
            if (_handlers is null)
            {
                try
                {
                    Windows.System.Power.PowerManager.BatteryStatusChanged += Forward;
                }
#pragma warning disable CA1031 // No power events: the scan just never pauses or resumes by itself.
                catch (Exception)
#pragma warning restore CA1031
                {
                }
            }

            _handlers += value;
        }

        remove
        {
            _handlers -= value;
            if (_handlers is null)
            {
                try
                {
                    Windows.System.Power.PowerManager.BatteryStatusChanged -= Forward;
                }
#pragma warning disable CA1031
                catch (Exception)
#pragma warning restore CA1031
                {
                }
            }
        }
    }

    private EventHandler? _handlers;

    private void Forward(object? sender, object e) => _handlers?.Invoke(this, EventArgs.Empty);
}

/// <summary>F25: the standard folder picker, for a Custom scan's folders and the folders never searched.</summary>
public sealed class FolderDialog(Window owner) : IFolderPicker
{
    public string? AskForFolder(string title)
    {
        var dialog = new OpenFolderDialog { Title = title, Multiselect = false };
        return dialog.ShowDialog(owner) == true ? dialog.FolderName : null;
    }
}

/// <summary>Copies text (a file location) to the Windows clipboard.</summary>
public sealed class WindowsClipboard : IClipboardService
{
    public void SetText(string text) => Clipboard.SetText(text);
}

/// <summary>The standard Save dialog, limited to HTML files and starting in Documents.</summary>
public sealed class SaveDialog(Window owner) : ISaveFileService
{
    public string? AskForHtmlPath(string suggestedFileName)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save the report",
            Filter = "HTML report (*.html)|*.html",
            DefaultExt = ".html",
            AddExtension = true,
            OverwritePrompt = true,
            FileName = suggestedFileName,
            InitialDirectory = System.Environment.GetFolderPath(System.Environment.SpecialFolder.MyDocuments),
        };

        return dialog.ShowDialog(owner) == true ? dialog.FileName : null;
    }
}

/// <summary>
/// Writes the report the user asked to export, to the path the export policy has already allowed. As a
/// second guard it refuses a folder or existing file that is a link (reparse point), so the write
/// cannot be redirected into a scanned location.
/// </summary>
public sealed class ReportFileWriter : IReportFileWriter
{
    public void Write(string path, string text)
    {
        var folder = new DirectoryInfo(Path.GetDirectoryName(path)!);
        if (!folder.Exists || folder.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new IOException("The folder does not exist or is a link.");
        }

        var file = new FileInfo(path);
        if (file.Exists && file.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new IOException("The file is a link.");
        }

        using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false));
        writer.Write(text);
    }
}

/// <summary>Opens a location in File Explorer through the reviewed shell call, after its safety checks.</summary>
public sealed class ExplorerLocationOpener : IFileLocationOpener
{
    public (bool Opened, string? Reason) TryOpen(string path) => Native.Shell.ShellLocation.Default.TryOpen(path);
}

/// <summary>
/// "Fix this" for this user: the planner, and the writer with its undo journal in
/// %LOCALAPPDATA%\RavionixAIGuard. Leftover temp files from an interrupted fix are cleared at start.
/// </summary>
public sealed class SettingsFixService : IFixService
{
    public const string ChangedMessage = "AI Guard's records were changed outside the app. Review them in Protection first. Nothing was changed.";

    private readonly SettingsFixWriter _writer;
    private readonly Protection.Signer? _signer;

    /// <summary>
    /// F11: with a <paramref name="signer"/>, the undo list is signed after every fix and undo, and checked before each:
    /// a list changed outside the app makes no fix until it is reviewed, and its changed records lose their Undo.
    /// </summary>
    public SettingsFixService(ScanEnvironment environment, TimeProvider time, Protection.Signer? signer = null)
    {
        var reader = new SafeFileReader(new NeverReadPolicy(environment), ReadLimits.Default);
        _writer = new SettingsFixWriter(environment, FixJournal.ForUser(environment, reader), time);
        _signer = signer;
        _writer.CleanUpLeftovers();
    }

    public JournalIntegrity Integrity()
    {
        if (_signer is null)
        {
            return JournalIntegrity.Ok;
        }

        var check = _signer.Verify(_writer.Journal.Path, Canonical());
        if (check.State == Protection.IntegrityState.NotYetSigned)
        {
            // The first run with F11: the list as it is now is trusted once, and signed.
            Sign([]);
            return JournalIntegrity.Ok;
        }

        var untrusted = check.Affected.Select(id => Guid.TryParse(id, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
        return new JournalIntegrity(check.State == Protection.IntegrityState.Changed, check.ChangedAt, untrusted);
    }

    public void AcceptChanges()
    {
        if (_signer is not null)
        {
            Sign(Integrity().Untrusted);
        }
    }

    private List<(string Id, string Canonical)> Canonical() =>
        [.. _writer.Journal.Load().Select(r => (r.Id.ToString("D"), Protection.JournalText.Of(r)))];

    private void Sign(IEnumerable<Guid> untrusted) =>
        _signer?.Sign(_writer.Journal.Path, Canonical(), untrusted.Select(g => g.ToString("D")));

    public FixOffer? OfferFor(RiskItem item, MachineScanResult result) => FixPlanner.For(item, result.ClaudeCode.Model);

    public FixOffer Hardening(MachineScanResult result, bool blockSkillShell) => FixPlanner.Hardening(result.ClaudeCode.Model, blockSkillShell);

    public FixOffer LiveModeOn(MachineScanResult result, string command) => FixPlanner.LiveModeOn(result.ClaudeCode.Model, command);

    public FixOffer LiveModeOff(MachineScanResult result, string command) => FixPlanner.LiveModeOff(result.ClaudeCode.Model, command);

    public FixOffer LiveModeRepoint(MachineScanResult result, string command) => FixPlanner.LiveModeRepoint(result.ClaudeCode.Model, command);

    public FixOutcome Apply(FixPlan plan)
    {
        var integrity = Integrity();
        if (integrity.Changed)
        {
            return new FixOutcome(FixStatus.Refused, ChangedMessage);
        }

        var outcome = _writer.Apply(plan);
        Sign(integrity.Untrusted);
        return outcome;
    }

    public FixOutcome Undo(Guid id)
    {
        var integrity = Integrity();
        if (integrity.Changed || integrity.Untrusted.Contains(id))
        {
            return new FixOutcome(FixStatus.Refused, integrity.Changed ? ChangedMessage : "This record was changed outside AI Guard, so it can't be undone from here. Nothing was changed.");
        }

        var outcome = _writer.Undo(id);
        Sign(integrity.Untrusted);
        return outcome;
    }

    public IReadOnlyList<FixRecord> Undoable() => _writer.Undoable();
}

/// <summary>
/// The app's own dialogs (F6): the fix preview for a fix, and a Yes/No question for hardening and undo. Both
/// default to the answer that changes nothing.
/// </summary>
public sealed class DialogConfirm(Window owner) : IConfirmService
{
    public bool Confirm(string title, string message) =>
        new ConfirmDialog(title, message) { Owner = owner }.ShowDialog() == true;

    public bool ConfirmFix(FixPreviewViewModel preview) =>
        new FixDialog(preview) { Owner = owner }.ShowDialog() == true;

    public bool ConfirmBatch(BatchFixViewModel batch) =>
        new BatchFixDialog(batch) { Owner = owner }.ShowDialog() == true;
}
