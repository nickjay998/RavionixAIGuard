using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Projects;

/// <summary>F25: how much of the PC a scan searches for project folders.</summary>
public enum ScanType
{
    /// <summary>No drive search: the AI tools' own settings and the project folders they record.</summary>
    Quick,

    /// <summary>Every drive ticked in "Where to search".</summary>
    Full,

    /// <summary>The drives and folders the user picks for this scan.</summary>
    Custom,
}

/// <summary>F25: what kind of drive a drive letter is. Only <see cref="Fixed"/> is searched unless the user ticks it.</summary>
public enum DriveKind
{
    Fixed,
    Removable,
    Network,

    /// <summary>A cloud service's drive letter (Google Drive): its files may download when opened.</summary>
    Cloud,
    Optical,
    Other,
}

/// <summary>F25: what to do with OneDrive and other cloud folders.</summary>
public enum CloudFolderMode
{
    /// <summary>Not entered at all (the default).</summary>
    Skip,

    /// <summary>Files already on this PC are checked; anything online-only is named and never opened or listed.</summary>
    LocalOnly,
}

/// <summary>
/// A drive letter as Windows reports it. <see cref="Ready"/> is false for a locked or empty drive; <see cref="Responding"/>
/// is false when asking whether it was ready took too long (a sleeping network or USB drive), so it is left out.
/// </summary>
public sealed record ScanDrive(string Root, DriveKind Kind, string? Label = null, bool Ready = true, bool Responding = true)
{
    /// <summary>"Where to search" ticks fixed drives and nothing else unless the user changes it.</summary>
    public bool OnByDefault => Kind == DriveKind.Fixed;

    /// <summary>
    /// The kind from what <see cref="DriveInfo"/> reports. Google Drive for desktop mounts as a local-looking drive, so it
    /// is known by its volume label or file system name (a heuristic, design note section 50). Anything unknown is
    /// <see cref="DriveKind.Other"/>, which is off by default like a network drive.
    /// </summary>
    public static DriveKind Classify(DriveType type, string? format, string? label)
    {
        if ((label?.Contains("Google Drive", StringComparison.OrdinalIgnoreCase) ?? false)
            || (format?.Contains("GoogleDrive", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            return DriveKind.Cloud;
        }

        return type switch
        {
            DriveType.Fixed => DriveKind.Fixed,
            DriveType.Removable => DriveKind.Removable,
            DriveType.Network => DriveKind.Network,
            DriveType.CDRom => DriveKind.Optical,
            _ => DriveKind.Other,
        };
    }
}

/// <summary>Something a scan did not search, and why, in words for the results and the report.</summary>
public sealed record NotSearched(string What, string Why);

/// <summary>What the folder search walks, and what it leaves out.</summary>
public sealed record SearchPlan(IReadOnlyList<string> Roots, IReadOnlyList<NotSearched> Left);

/// <summary>
/// F25: the scan the user chose. <see cref="Drives"/> is the "Where to search" list (null: the default, fixed drives);
/// a Custom scan searches <see cref="Drives"/> and <see cref="Folders"/> only. Folders in <see cref="SkipFolders"/> are
/// never entered. Plain data: it says where to look and never touches the disk itself.
/// </summary>
public sealed record ScanScope
{
    public ScanType Type { get; init; } = ScanType.Quick;

    public IReadOnlyList<string>? Drives { get; init; }

    public IReadOnlyList<string> Folders { get; init; } = [];

    public IReadOnlyList<string> SkipFolders { get; init; } = [];

    public CloudFolderMode Cloud { get; init; } = CloudFolderMode.Skip;

    public static ScanScope Quick { get; } = new();

    public static ScanScope Full { get; } = new() { Type = ScanType.Full };

    /// <summary>A Custom scan needs at least one drive or folder; the app keeps Start off until then.</summary>
    public bool HasSomethingToSearch => Type != ScanType.Custom || (Drives?.Count ?? 0) + Folders.Count > 0;

    /// <summary>The roots to walk on this PC's <paramref name="drives"/>, and what is left out with the reason.</summary>
    public SearchPlan Plan(IReadOnlyList<ScanDrive> drives)
    {
        ArgumentNullException.ThrowIfNull(drives);
        var roots = new List<string>();
        var left = new List<NotSearched>();
        if (Type == ScanType.Quick)
        {
            left.Add(new NotSearched("Your drives", "A Quick scan checks your AI tools and the project folders they record. Run a Full scan to search your drives for other project folders."));
            return new SearchPlan(roots, left);
        }

        var ticked = Drives ?? (Type == ScanType.Full ? [.. drives.Where(d => d.OnByDefault).Select(d => d.Root)] : []);
        bool Ticked(string root) => ticked.Any(t => SameRoot(t, root));

        foreach (var drive in drives)
        {
            var label = Name(drive);
            if (!Ticked(drive.Root))
            {
                // A Custom scan names only the drives it was asked for; a Full scan names every drive left out.
                if (Type == ScanType.Full)
                {
                    left.Add(new NotSearched(label, drive.OnByDefault ? "Turned off in Where to search." : $"{KindWords(drive.Kind)} are off unless you tick them in Where to search."));
                }

                continue;
            }

            if (!drive.Responding)
            {
                left.Add(new NotSearched(label, "The drive did not respond, so it was left out."));
            }
            else if (!drive.Ready)
            {
                left.Add(new NotSearched(label, "The drive is locked or could not be read."));
            }
            else if (drive.Kind == DriveKind.Cloud && Cloud == CloudFolderMode.Skip)
            {
                left.Add(new NotSearched(label, "A cloud drive: opening its files can download them. Cloud folders are set to Skip."));
            }
            else
            {
                roots.Add(drive.Root);
            }
        }

        foreach (var missing in ticked.Where(t => !drives.Any(d => SameRoot(d.Root, t))))
        {
            left.Add(new NotSearched(Letter(missing), "The drive is not connected."));
        }

        if (Type == ScanType.Custom)
        {
            foreach (var folder in Folders.Where(f => Path.IsPathFullyQualified(f)))
            {
                // Cloud roots are not known here; the walk names a folder inside one itself.
                if (ReasonToLeave(folder, drives, []) is { } why)
                {
                    left.Add(new NotSearched(Path.TrimEndingDirectorySeparator(folder), why));
                }
                else
                {
                    roots.Add(folder);
                }
            }
        }

        foreach (var skip in SkipFolders.Where(f => Path.IsPathFullyQualified(f)))
        {
            left.Add(new NotSearched(Path.TrimEndingDirectorySeparator(skip), "You chose to skip this folder."));
        }

        return new SearchPlan(WithoutNested(roots), left);
    }

    /// <summary>Network folders are searched only when a network drive is ticked in "Where to search".</summary>
    public bool AllowsNetwork(IReadOnlyList<ScanDrive> drives) =>
        Drives?.Any(t => drives.Any(d => d.Kind == DriveKind.Network && SameRoot(d.Root, t))) ?? false;

    /// <summary>
    /// Why this scope leaves a folder out, decided from its path alone and before anything touches it, or null. A
    /// network path (\\server\share, or a network drive's letter) opens a connection and can hang, so it is left out
    /// unless network drives are on. A device path (\\?\, \\.\) is never searched. A folder in a cloud folder or on a
    /// cloud drive is left out while cloud folders are set to Skip.
    /// </summary>
    public string? ReasonToLeave(string path, IReadOnlyList<ScanDrive> drives, IReadOnlyList<string> cloudRoots)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(drives);
        ArgumentNullException.ThrowIfNull(cloudRoots);
        var slashed = path.Replace('/', '\\');
        var unc = slashed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase);
        if (!unc && (slashed.StartsWith(@"\\?\", StringComparison.Ordinal) || slashed.StartsWith(@"\\.\", StringComparison.Ordinal)))
        {
            return "A device path, which is never searched.";
        }

        var drive = drives.Where(d => CloudFiles.IsUnder(slashed, [d.Root])).MaxBy(d => d.Root.Length);
        if ((unc || slashed.StartsWith(@"\\", StringComparison.Ordinal) || drive?.Kind == DriveKind.Network) && !AllowsNetwork(drives))
        {
            return "A network folder. Network drives are off in Where to search.";
        }

        if (Cloud == CloudFolderMode.Skip && (drive?.Kind == DriveKind.Cloud || CloudFiles.IsUnder(slashed, cloudRoots)))
        {
            return "In a cloud folder. Cloud folders are set to Skip in Where to search.";
        }

        return null;
    }

    /// <summary>A root inside another root would be walked twice; only the outer one is kept.</summary>
    internal static List<string> WithoutNested(IEnumerable<string> roots)
    {
        var full = roots.Select(r => Path.GetFullPath(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return [.. full.Where(r => !full.Any(o => !string.Equals(o, r, StringComparison.OrdinalIgnoreCase) && CloudFiles.IsUnder(r, [o])))];
    }

    private static bool SameRoot(string a, string b) =>
        string.Equals(Path.TrimEndingDirectorySeparator(a), Path.TrimEndingDirectorySeparator(b), StringComparison.OrdinalIgnoreCase);

    private static string Name(ScanDrive drive)
    {
        var letter = Letter(drive.Root);
        return string.IsNullOrWhiteSpace(drive.Label) ? letter : $"{letter} ({drive.Label})";
    }

    /// <summary>"D:" for "D:\" (TrimEndingDirectorySeparator keeps a root's separator).</summary>
    private static string Letter(string root) => root.Length > 2 ? root.TrimEnd('\\', '/') : root;

    private static string KindWords(DriveKind kind) => kind switch
    {
        DriveKind.Removable => "USB and other removable drives",
        DriveKind.Network => "Network drives",
        DriveKind.Cloud => "Cloud drives",
        DriveKind.Optical => "Disc drives",
        _ => "Other drives",
    };
}

/// <summary>
/// F25: what a scan covered, for the results header and the report: its type, when it started, how long it took, what
/// was searched and what was not, with the reason. Paths are as found; the app folds the profile folder when it shows
/// or exports them.
/// </summary>
public sealed record ScanScopeReport(ScanType Type, DateTimeOffset Started, TimeSpan Duration, IReadOnlyList<string> Searched, IReadOnlyList<NotSearched> Left)
{
    public static ScanScopeReport None { get; } = new(ScanType.Quick, DateTimeOffset.MinValue, TimeSpan.Zero, [], []);

    /// <summary>F25c: how long the scan waited because the PC was on battery (part of <see cref="Duration"/>).</summary>
    public TimeSpan PausedFor { get; init; }

    /// <summary>"took 4 minutes 2 s, paused 3 min 00 s on battery".</summary>
    public string TookText => PausedFor >= TimeSpan.FromSeconds(1)
        ? $"took {DurationText}, paused {Words(PausedFor)} on battery"
        : $"took {DurationText}";

    /// <summary>False for a scan run without a scope (the CLI, tests): there is nothing to say about its coverage.</summary>
    public bool IsKnown => Started != DateTimeOffset.MinValue;

    public string TypeName => TypeNames(Type);

    /// <summary>"under a second", "12 seconds", "3 min 05 s".</summary>
    public string DurationText => Words(Duration);

    /// <summary>"under a second", "12 seconds", "3 min 05 s".</summary>
    public static string Words(TimeSpan span) => span < TimeSpan.FromSeconds(1) ? "under a second"
        : span < TimeSpan.FromMinutes(1) ? $"{(int)span.TotalSeconds} second{((int)span.TotalSeconds == 1 ? string.Empty : "s")}"
        : string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{(int)span.TotalMinutes} min {span.Seconds:00} s");

    public static string TypeNames(ScanType type) => type switch
    {
        ScanType.Quick => "Quick scan",
        ScanType.Full => "Full scan",
        _ => "Custom scan",
    };
}
