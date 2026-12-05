using Ravionix.AIGuard.Core.Agents;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F10: what Watch mode keeps an eye on, from the last scan. The files the scan read for agent permissions, and the
/// folders that hold them or could gain one (a project folder and its .claude folder, the user's .claude folder).
/// Never a whole drive: a folder found later joins after the next full scan, when the list is built again.
/// </summary>
public sealed record WatchTargets(IReadOnlyList<string> Files, IReadOnlyList<WatchFolder> Folders)
{
    /// <summary>More folders than this are not watched; the Watch panel says so.</summary>
    public const int MaxFolders = 1_500;

    public static WatchTargets Empty { get; } = new([], []);

    /// <summary>Folders past <see cref="MaxFolders"/> that were left out.</summary>
    public int LeftOut { get; init; }

    public static WatchTargets From(MachineScanResult result, IO.ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(environment);

        var model = result.ClaudeCode.Model;
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void File(string? path)
        {
            if (Local(path))
            {
                files.Add(path!);
            }
        }

        foreach (var doc in model.UserChain.Concat(model.Managed).Concat(model.Projects.SelectMany(p => p.Documents)))
        {
            File(doc.Source.Path);
        }

        foreach (var server in model.UserServers.Concat(model.Projects.SelectMany(p => p.McpFileServers.Concat(p.LocalServers))))
        {
            File(server.Source.Path);
        }

        foreach (var evidence in result.Agents.SelectMany(a => a.Evidence))
        {
            File(evidence.Path);
        }

        // A folder is watched when it holds a watched file, and so is every place a settings file could appear.
        var folders = new Dictionary<string, WatchFolder>(StringComparer.OrdinalIgnoreCase);
        void Folder(string? path, string root)
        {
            if (Local(path) && !folders.ContainsKey(path!))
            {
                folders[path!] = new WatchFolder(path!, root);
            }
        }

        foreach (var file in files)
        {
            var folder = Path.GetDirectoryName(file);
            Folder(folder, RootOf(model, file) ?? folder!);
        }

        foreach (var project in model.Projects.Where(p => !p.IsUserHome))
        {
            Folder(project.Root, project.Root);
            Folder(Path.Combine(project.Root, ".claude"), project.Root);
        }

        // The user's own settings folder, where settings.json can appear even when there is none yet.
        Folder(environment.ClaudeConfigDir, string.Empty);

        // F27d: while the mode lock is watched, its folders too, so removing the file or a whole folder is noticed.
        if (environment.ModeLockWatched)
        {
            var lockFolder = ClaudeCode.ModeLock.Folder(environment.ProgramFiles);
            Folder(lockFolder, string.Empty);
            Folder(Path.GetDirectoryName(lockFolder), string.Empty);
        }

        var ordered = folders.Values.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
        return new WatchTargets([.. files.Order(StringComparer.OrdinalIgnoreCase)], [.. ordered.Take(MaxFolders)])
        {
            LeftOut = Math.Max(0, ordered.Count - MaxFolders),
        };
    }

    /// <summary>
    /// F28 review: the settings files this scan read and parsed. Not those it only tried: a missing, locked or malformed
    /// file leaves no document, and proves nothing about what is in it.
    /// </summary>
    public static IReadOnlySet<string> ParsedSettings(MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var model = result.ClaudeCode.Model;
        return model.UserChain.Concat(model.Managed).Concat(model.Projects.SelectMany(p => p.Documents))
            .Select(d => d.Source.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>F28: these targets and <paramref name="other"/>'s together, for a scan that may only add to what is watched.</summary>
    public WatchTargets With(WatchTargets other)
    {
        ArgumentNullException.ThrowIfNull(other);
        var folders = Folders.Concat(other.Folders).DistinctBy(f => f.Path, StringComparer.OrdinalIgnoreCase)
            .OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList();
        return new WatchTargets([.. Files.Concat(other.Files).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)], [.. folders.Take(MaxFolders)])
        {
            LeftOut = Math.Max(Math.Max(LeftOut, other.LeftOut), folders.Count - MaxFolders),
        };
    }

    /// <summary>The project folder a file belongs to, or null for user-level files.</summary>
    private static string? RootOf(ClaudeCode.ClaudeScanModel model, string file) =>
        model.Projects.Where(p => !p.IsUserHome && file.StartsWith(p.Root, StringComparison.OrdinalIgnoreCase)
                && (file.Length == p.Root.Length || file[p.Root.Length] is '\\' or '/'))
            .OrderByDescending(p => p.Root.Length)
            .Select(p => p.Root)
            .FirstOrDefault();

    /// <summary>A real local path: no network share, no device path.</summary>
    private static bool Local(string? path) =>
        !string.IsNullOrWhiteSpace(path) && Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal);
}

/// <summary>
/// One folder to watch, and the project folder it belongs to (its <see cref="Root"/>), so a change there re-reads
/// only that folder; an empty root means user-level settings, which every agent's level reads.
/// </summary>
public sealed record WatchFolder(string Path, string Root)
{
    public bool IsUserLevel => Root.Length == 0;
}
