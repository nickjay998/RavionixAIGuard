using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using Ravionix.AIGuard.Core.Projects;
using Ravionix.AIGuard.Desktop.Watch;

namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>F25: asks for a folder to add to a Custom scan or to the folders never searched. Null when cancelled.</summary>
public interface IFolderPicker
{
    string? AskForFolder(string title);
}

/// <summary>
/// F25: the scan type (Quick, Full or Custom) and "Where to search": which drives a Full scan searches, folders it never
/// enters, and what to do with cloud folders. The type and "Where to search" are saved with the other settings; a Custom
/// scan's own drives and folders are for that scan only. Drives are read off the window's thread, since a sleeping
/// drive can take up to two seconds to answer.
/// </summary>
public sealed class ScanScopeViewModel : INotifyPropertyChanged
{
    private readonly Func<SearchSettings> _load;
    private readonly Action<SearchSettings> _save;
    private readonly Func<IReadOnlyList<ScanDrive>> _readDrives;
    private readonly IFolderPicker? _picker;
    private readonly Func<string, Task<bool>> _gate;
    private ScanType _type;
    private bool _isLoadingDrives;
    private bool _drivesLoaded;

    /// <param name="gate">
    /// F11 (Advisor, F25b): asks the user to confirm it's them (Windows Hello or the typed word) before a change that
    /// makes scans cover less: a folder added to the folders never searched, a drive in the PC unticked, or cloud
    /// folders set back to Skip. False changes nothing. Changes that cover more, and a Custom scan, never ask.
    /// </param>
    public ScanScopeViewModel(Func<SearchSettings> load, Action<SearchSettings> save, Func<IReadOnlyList<ScanDrive>> readDrives, IFolderPicker? picker = null, Func<string, Task<bool>>? gate = null)
    {
        _load = load ?? throw new ArgumentNullException(nameof(load));
        _save = save ?? throw new ArgumentNullException(nameof(save));
        _readDrives = readDrives ?? throw new ArgumentNullException(nameof(readDrives));
        _picker = picker;
        _gate = gate ?? (_ => Task.FromResult(true));
        var settings = load();
        _type = settings.Type;
        foreach (var folder in settings.SkipFolders)
        {
            SkipFolders.Add(Folder(folder, SkipFolders, SaveWhere));
        }

        AddSkipFolderCommand = new RelayCommand(() => _ = AddSkipFolderAsync(), () => _picker is not null);
        AddCustomFolderCommand = new RelayCommand(() => Add("Choose a folder to scan", CustomFolders, Changed), () => _picker is not null);
    }

    /// <summary>A folder added to the folders never searched: the scan covers less, so the user confirms it's them first.</summary>
    public async Task AddSkipFolderAsync()
    {
        var path = _picker?.AskForFolder("Choose a folder to leave out of scans");
        if (path is null || !SearchSettings.IsUsablePath(path) || SkipFolders.Count >= SearchSettings.MaxPaths || SkipFolders.Any(f => SameRoot(f.Path, path)))
        {
            return;
        }

        if (await _gate($"leave {path} out of scans").ConfigureAwait(true))
        {
            SkipFolders.Add(Folder(path, SkipFolders, SaveWhere));
            SaveWhere();
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Raised when what Start would scan changes (the type, or a Custom scan's picks).</summary>
    public event EventHandler? ScopeChanged;

    public ScanType Type
    {
        get => _type;
        set
        {
            if (_type == value)
            {
                return;
            }

            _type = value;
            Raise(nameof(Type), nameof(IsQuick), nameof(IsFull), nameof(IsCustom), nameof(ShowWhereToSearch), nameof(TypeText), nameof(StartText), nameof(StartLine), nameof(Estimate));
            if (value != ScanType.Custom)
            {
                // Quick or Full is offered again next time; Custom is for this scan only.
                _save(_load() with { Type = value });
            }

            if (value != ScanType.Quick)
            {
                _ = LoadDrivesAsync();
            }

            Changed();
        }
    }

    public bool IsQuick
    {
        get => _type == ScanType.Quick;
        set
        {
            if (value)
            {
                Type = ScanType.Quick;
            }
        }
    }

    public bool IsFull
    {
        get => _type == ScanType.Full;
        set
        {
            if (value)
            {
                Type = ScanType.Full;
            }
        }
    }

    public bool IsCustom
    {
        get => _type == ScanType.Custom;
        set
        {
            if (value)
            {
                Type = ScanType.Custom;
            }
        }
    }

    /// <summary>A Custom scan shows only its own picks, so its ticks are never confused with the Full scan settings (Advisor).</summary>
    public bool ShowWhereToSearch => _type != ScanType.Custom;

    public string TypeText => _type switch
    {
        ScanType.Quick => "Your AI tools and the project folders they record. No drive search.",
        ScanType.Full => "Also searches the drives ticked in Where to search for other project folders. Takes longer.",
        _ => "Only the drives and folders you pick below.",
    };

    /// <summary>
    /// Under Start: "Quick scan: Your AI tools and the project folders they record. No drive search. Last time it took 12
    /// seconds." F25c: the estimate is the last finished scan of that type on this PC, said as such; none before one.
    /// </summary>
    public string StartLine => Estimate is { } took ? $"{StartText}: {TypeText} Last time it took {ScanScopeReport.Words(took)}." : $"{StartText}: {TypeText}";

    /// <summary>F25c: how long the last finished scan of this type took; null for Custom or before one finished.</summary>
    public TimeSpan? Estimate => _type switch
    {
        ScanType.Quick => _load().LastQuick,
        ScanType.Full => _load().LastFull,
        _ => null,
    };

    /// <summary>F25c: "Pause scans on battery". Off by default; it never makes a scan cover less, so it never asks.</summary>
    public bool PauseOnBattery
    {
        get => _load().PauseOnBattery;
        set
        {
            if (value != _load().PauseOnBattery)
            {
                _save(_load() with { PauseOnBattery = value });
                Raise(nameof(PauseOnBattery));
            }
        }
    }

    /// <summary>F25c2: "Offer to scan USB drives when they're plugged in". Off by default; it only widens what is checked, so it never asks.</summary>
    public bool OfferUsb
    {
        get => _load().OfferUsb;
        set
        {
            if (value != _load().OfferUsb)
            {
                _save(_load() with { OfferUsb = value });
                Raise(nameof(OfferUsb));
            }
        }
    }

    /// <summary>F25c: a scan finished (not cancelled): its time is kept for the next estimate. Paused time is left out.</summary>
    public void Finished(ScanScopeReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var took = report.Duration - report.PausedFor;
        if (!report.IsKnown || took < TimeSpan.Zero || took > SearchSettings.MaxKeptDuration)
        {
            return;
        }

        var settings = _load();
        if (report.Type == ScanType.Quick)
        {
            _save(settings with { LastQuick = took });
        }
        else if (report.Type == ScanType.Full)
        {
            _save(settings with { LastFull = took });
        }

        Raise(nameof(Estimate), nameof(StartLine));
    }

    public string StartText => _type switch
    {
        ScanType.Quick => "Quick scan",
        ScanType.Full => "Full scan",
        _ => "Custom scan",
    };

    /// <summary>"Where to search": the drives a Full scan searches. Ticking one saves at once.</summary>
    public ObservableCollection<DriveChoiceViewModel> Drives { get; } = [];

    /// <summary>A Custom scan's drives, none ticked to start with.</summary>
    public ObservableCollection<DriveChoiceViewModel> CustomDrives { get; } = [];

    public ObservableCollection<FolderChoiceViewModel> CustomFolders { get; } = [];

    public ObservableCollection<FolderChoiceViewModel> SkipFolders { get; } = [];

    public ICommand AddSkipFolderCommand { get; }

    public ICommand AddCustomFolderCommand { get; }

    public bool HasSkipFolders => SkipFolders.Count > 0;

    public bool HasNoSkipFolders => SkipFolders.Count == 0;

    public bool HasCustomFolders => CustomFolders.Count > 0;

    public bool IsLoadingDrives
    {
        get => _isLoadingDrives;
        private set => Set(ref _isLoadingDrives, value);
    }

    public bool CloudSkip
    {
        get => _load().Cloud == CloudFolderMode.Skip;
        set
        {
            if (value)
            {
                SetCloud(CloudFolderMode.Skip);
            }
        }
    }

    public bool CloudLocalOnly
    {
        get => _load().Cloud == CloudFolderMode.LocalOnly;
        set
        {
            if (value)
            {
                SetCloud(CloudFolderMode.LocalOnly);
            }
        }
    }

    /// <summary>A Custom scan needs at least one drive or folder (Advisor): Start stays off and says why.</summary>
    public bool CanStart => Current().HasSomethingToSearch;

    public string CannotStartText => CanStart ? string.Empty : "Pick at least one drive or folder for a Custom scan.";

    /// <summary>What Start scans now.</summary>
    public ScanScope Current() => _load().Scope(
        _type,
        [.. CustomDrives.Where(d => d.IsTicked).Select(d => d.Root)],
        [.. CustomFolders.Select(f => f.Path)]);

    /// <summary>Reads the drives once (off the window's thread) for "Where to search" and a Custom scan.</summary>
    public async Task LoadDrivesAsync()
    {
        if (_drivesLoaded || IsLoadingDrives)
        {
            return;
        }

        IsLoadingDrives = true;
        try
        {
            var drives = await Task.Run(_readDrives).ConfigureAwait(true);
            ShowDrives(drives);
        }
        finally
        {
            IsLoadingDrives = false;
        }
    }

    /// <summary>Puts the drives in both lists: "Where to search" ticked as saved, a Custom scan's unticked.</summary>
    public void ShowDrives(IReadOnlyList<ScanDrive> drives)
    {
        ArgumentNullException.ThrowIfNull(drives);
        _drivesLoaded = true;
        var saved = _load().Drives;
        Drives.Clear();
        CustomDrives.Clear();
        foreach (var drive in drives)
        {
            var ticked = saved is null ? drive.OnByDefault : saved.Any(s => SameRoot(s, drive.Root));
            Drives.Add(new DriveChoiceViewModel(drive, ticked, WhereTicked));
            CustomDrives.Add(new DriveChoiceViewModel(drive, false, _ => Changed()));
        }
    }

    private void SetCloud(CloudFolderMode mode)
    {
        if (_load().Cloud == mode)
        {
            return;
        }

        if (mode == CloudFolderMode.LocalOnly)
        {
            _save(_load() with { Cloud = mode });
            Raise(nameof(CloudSkip), nameof(CloudLocalOnly));
            return;
        }

        _ = SkipCloudAsync();
    }

    /// <summary>Back to skipping cloud folders: scans cover less, so the user confirms it's them first.</summary>
    private async Task SkipCloudAsync()
    {
        if (await _gate("skip cloud folders in scans").ConfigureAwait(true))
        {
            _save(_load() with { Cloud = CloudFolderMode.Skip });
        }

        // Saved or not, the choice shown is the one saved.
        Raise(nameof(CloudSkip), nameof(CloudLocalOnly));
    }

    /// <summary>A "Where to search" tick changed. Unticking a drive in the PC covers less, so it is confirmed first.</summary>
    private void WhereTicked(DriveChoiceViewModel drive)
    {
        if (drive.IsTicked || drive.Drive.Kind != DriveKind.Fixed)
        {
            SaveWhere();
            return;
        }

        _ = UntickAsync(drive);
    }

    private async Task UntickAsync(DriveChoiceViewModel drive)
    {
        if (await _gate($"stop searching {drive.Name.Trim()} in Full scans").ConfigureAwait(true))
        {
            SaveWhere();
        }
        else
        {
            drive.PutBack(true);
        }
    }

    /// <summary>
    /// Saves "Where to search". While the ticks are the default (fixed drives only) nothing is saved, so a fixed drive added
    /// later is searched; a ticked drive that is unplugged now stays ticked for when it is back.
    /// </summary>
    private void SaveWhere()
    {
        var settings = _load();
        var isDefault = Drives.All(d => d.IsTicked == d.Drive.OnByDefault);
        var away = (settings.Drives ?? []).Where(s => !Drives.Any(d => SameRoot(d.Root, s))).ToList();
        IReadOnlyList<string>? drives = isDefault && away.Count == 0 ? null : [.. away.Concat(Drives.Where(d => d.IsTicked).Select(d => d.Root))];
        _save(settings with { Drives = drives, SkipFolders = [.. SkipFolders.Select(f => f.Path)] });
        Raise(nameof(HasSkipFolders));
        Changed();
    }

    private void Add(string title, ObservableCollection<FolderChoiceViewModel> list, Action changed)
    {
        var path = _picker?.AskForFolder(title);
        if (path is null || !SearchSettings.IsUsablePath(path) || list.Count >= SearchSettings.MaxPaths || list.Any(f => SameRoot(f.Path, path)))
        {
            return;
        }

        list.Add(Folder(path, list, changed));
        changed();
    }

    private static FolderChoiceViewModel Folder(string path, ObservableCollection<FolderChoiceViewModel> list, Action changed)
    {
        FolderChoiceViewModel? choice = null;
        choice = new FolderChoiceViewModel(path, new RelayCommand(() =>
        {
            list.Remove(choice!);
            changed();
        }, () => true));
        return choice;
    }

    private void Changed()
    {
        Raise(nameof(CanStart), nameof(CannotStartText), nameof(HasCustomFolders), nameof(HasSkipFolders), nameof(HasNoSkipFolders));
        ScopeChanged?.Invoke(this, EventArgs.Empty);
    }

    private static bool SameRoot(string a, string b) =>
        string.Equals(Path.TrimEndingDirectorySeparator(a), Path.TrimEndingDirectorySeparator(b), StringComparison.OrdinalIgnoreCase);

    private void Raise(params string[] names)
    {
        foreach (var name in names)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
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
}

/// <summary>A drive in "Where to search" or a Custom scan: its letter and label, what kind it is, and why it can't be ticked.</summary>
public sealed class DriveChoiceViewModel(ScanDrive drive, bool ticked, Action<DriveChoiceViewModel> changed) : INotifyPropertyChanged
{
    private bool _isTicked = ticked;

    public event PropertyChangedEventHandler? PropertyChanged;

    public ScanDrive Drive { get; } = drive;

    public string Root => Drive.Root;

    public string Name
    {
        get
        {
            var letter = Drive.Root.Length > 2 ? Drive.Root.TrimEnd('\\', '/') : Drive.Root;
            return Drive.Label is null ? letter : $"{letter}  {Drive.Label}";
        }
    }

    public string KindText => Drive.Kind switch
    {
        DriveKind.Fixed => "Drive in this PC",
        DriveKind.Removable => "USB or other removable drive. Only read, never run.",
        DriveKind.Network => "Network drive. Searching it uses the network to read the files.",
        DriveKind.Cloud => "Cloud drive. Searched only if cloud folders are set to check what is on this PC.",
        DriveKind.Optical => "Disc drive",
        _ => "Other drive",
    };

    /// <summary>Why it can't be searched now, or empty.</summary>
    public string Note => !Drive.Responding ? "Not responding" : !Drive.Ready ? "Locked or not ready" : string.Empty;

    public bool CanTick => Drive.Responding && Drive.Ready;

    public bool IsTicked
    {
        get => _isTicked;
        set
        {
            if (_isTicked == value)
            {
                return;
            }

            _isTicked = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsTicked)));
            changed(this);
        }
    }

    public string AccessibleName => $"{Name}. {KindText} {Note}".Trim();

    /// <summary>Puts the tick back after the user did not confirm, without counting it as a change.</summary>
    public void PutBack(bool ticked)
    {
        _isTicked = ticked;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsTicked)));
    }
}

/// <summary>A folder in a Custom scan or in the folders never searched, with Remove.</summary>
public sealed record FolderChoiceViewModel(string Path, ICommand RemoveCommand)
{
    public string Shown => PathText.Middle(Path, 70);
}
