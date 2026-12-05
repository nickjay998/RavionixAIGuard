namespace Ravionix.AIGuard.Core.IO;

/// <summary>One entry found by <see cref="SafeDirectoryLister"/>.</summary>
public sealed record ListedEntry(string FullPath, string Name, bool IsDirectory, long Length);

/// <summary>Something the lister did not enter or return, and why. Becomes a finding when it matters.</summary>
public sealed record SkippedEntry(string FullPath, ReadStatus Reason, string? Detail = null);

/// <summary>The result of a bounded walk: what was found, what was skipped, and whether a cap stopped it.</summary>
public sealed record WalkResult(IReadOnlyList<ListedEntry> Entries, IReadOnlyList<SkippedEntry> Skipped, bool Truncated);

/// <summary>
/// Lists folders one level at a time, depth-tracked, never following a reparse point and never
/// entering a never-read folder.
/// <para>
/// Adapted from RavionixGuard's DirectoryWalker (src/SentinelGuard.Scanning/DirectoryWalker.cs, commit
/// 548cc97fa4d712da5411c5a3af242633a2a4f2c6): one level per listing so depth is exact, junctions and
/// symbolic links recorded and never entered, access-denied recorded and the walk goes on, and a hard
/// cap on entries. The scan pipeline types it was tied to are not carried over.
/// </para>
/// </summary>
public sealed class SafeDirectoryLister(SafeFileReader reader)
{
    private static readonly EnumerationOptions OneLevel = new()
    {
        RecurseSubdirectories = false,
        AttributesToSkip = 0,
        IgnoreInaccessible = false,
        ReturnSpecialDirectories = false,
    };

    private readonly SafeFileReader _reader = reader ?? throw new ArgumentNullException(nameof(reader));

    /// <summary>
    /// Walks <paramref name="root"/> to <paramref name="maxDepth"/> levels (0 = the root's own entries
    /// only). Returns files and folders found, in a stable order.
    /// </summary>
    /// <param name="reportDepthLimit">
    /// Record folders below <paramref name="maxDepth"/> as skipped and mark the walk truncated. Only for
    /// callers that want everything inside (add-on content scans). A deliberately shallow listing, such
    /// as the skills folder listed one level deep, leaves it off so the folders it does not enter are not
    /// reported as problems.
    /// </param>
    public WalkResult Walk(string root, int maxDepth, bool reportDepthLimit = false)
    {
        var entries = new List<ListedEntry>();
        var skipped = new List<SkippedEntry>();
        var limit = _reader.Limits.MaxWalkEntries;

        var resolved = _reader.Resolve(root, ignoreNeverRead: false, expectDirectory: true);
        if (resolved.Failure is not null)
        {
            if (resolved.Failure.Status != ReadStatus.NotFound)
            {
                skipped.Add(new SkippedEntry(resolved.FullPath, resolved.Failure.Status, resolved.Failure.Detail));
            }

            return new WalkResult(entries, skipped, Truncated: false);
        }

        var depthLimited = false;
        var pending = new Stack<(string Path, int Depth)>();
        pending.Push((resolved.FullPath, 0));

        while (pending.Count > 0)
        {
            var (directory, depth) = pending.Pop();
            var children = new List<FileSystemInfo>();

            try
            {
                children.AddRange(new DirectoryInfo(directory).EnumerateFileSystemInfos("*", OneLevel));
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                skipped.Add(new SkippedEntry(directory, ex is UnauthorizedAccessException ? ReadStatus.AccessDenied : ReadStatus.Failed));
                continue;
            }

            foreach (var child in children.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (entries.Count >= limit)
                {
                    skipped.Add(new SkippedEntry(child.FullName, ReadStatus.TooLarge, "Entry limit reached."));
                    return new WalkResult(entries, skipped, Truncated: true);
                }

                // Not on this PC (OneDrive online-only): neither listed nor opened (F8.2a).
                if (CloudFiles.NotLocal(child.Attributes, child is DirectoryInfo))
                {
                    skipped.Add(new SkippedEntry(child.FullName, ReadStatus.NotDownloaded, "In OneDrive, not downloaded, so not checked."));
                    continue;
                }

                // NEVER FOLLOWED. Checked on the entry the listing returned, before anything opens it. A OneDrive
                // placeholder that is on this PC is not a link.
                if (child.Attributes.HasFlag(FileAttributes.ReparsePoint) && !CloudFiles.IsPlaceholder(child, _reader.Policy.CloudRoots))
                {
                    skipped.Add(new SkippedEntry(child.FullName, ReadStatus.ReparsePoint, "Junction or symbolic link, not followed."));
                    continue;
                }

                if (_reader.Policy.IsRefused(child.FullName, out var reason))
                {
                    skipped.Add(new SkippedEntry(child.FullName, ReadStatus.Refused, reason));
                    continue;
                }

                // Windows trims a trailing dot or space when opening by path, so such an entry would be
                // read as a different (usually missing) one. Reported, not silently lost (M7a).
                if (child.Name.EndsWith('.') || child.Name.EndsWith(' '))
                {
                    skipped.Add(new SkippedEntry(child.FullName, ReadStatus.Failed, "The name ends with a dot or a space, which Windows programs cannot open normally."));
                    continue;
                }

                var isDirectory = child is DirectoryInfo;
                entries.Add(new ListedEntry(child.FullName, child.Name, isDirectory, child is FileInfo f ? SafeLength(f) : 0));

                if (isDirectory)
                {
                    if (depth + 1 <= maxDepth)
                    {
                        pending.Push((child.FullName, depth + 1));
                    }
                    else if (reportDepthLimit)
                    {
                        depthLimited = true;
                        skipped.Add(new SkippedEntry(child.FullName, ReadStatus.TooLarge, $"Deeper than the {maxDepth + 1}-level folder limit; not looked inside."));
                    }
                }
            }
        }

        return new WalkResult(entries, skipped, Truncated: depthLimited);
    }

    private static long SafeLength(FileInfo file)
    {
        try
        {
            return file.Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }
}
