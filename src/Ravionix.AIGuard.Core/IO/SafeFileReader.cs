using System.Collections.Concurrent;

namespace Ravionix.AIGuard.Core.IO;

public enum ReadStatus
{
    Ok = 0,
    NotFound = 1,

    /// <summary>On the never-read list, a network path, or an alternate data stream. Never opened.</summary>
    Refused = 2,

    /// <summary>The file, or a folder on the way to it, is a junction or symbolic link. Never followed.</summary>
    ReparsePoint = 3,

    TooLarge = 4,
    AccessDenied = 5,
    Locked = 6,
    Failed = 7,

    /// <summary>In OneDrive (or offline storage) and not on this PC; opening it would download it. Never opened.</summary>
    NotDownloaded = 8,
}

/// <summary>What happened when the scanner tried to read a file. Content is set only for <see cref="ReadStatus.Ok"/>.</summary>
public sealed record FileReadResult(string Path, ReadStatus Status, ReadOnlyMemory<byte> Content, long Length, string? Detail = null)
{
    public bool IsOk => Status == ReadStatus.Ok;

    /// <summary>True when <see cref="SafeFileReader.ReadPrefix"/> stopped before the end of the file.</summary>
    public bool Truncated { get; init; }
}

/// <summary>
/// The only way the scanner opens a file (promise 6).
/// <para>
/// Every read goes through the same checks, in this order: the path resolves; it is local (no UNC, so
/// opening it can never trigger network authentication); it names no alternate data stream; 8.3 short
/// names are expanded; it is not on the never-read list; neither the file nor any folder above it is a
/// junction or symbolic link; and it fits the size cap, measured on the open handle and again by
/// what is actually read. Files are opened read-only with full sharing and closed at once, so the
/// scan never locks or changes a user's file.
/// </para>
/// <para>
/// Adapted from RavionixGuard's BoundedFileReader and DirectoryWalker rules (commit
/// 548cc97fa4d712da5411c5a3af242633a2a4f2c6): length checked before reading, fixed caps, reparse
/// points never followed, access-denied recorded and skipped.
/// </para>
/// </summary>
public sealed class SafeFileReader
{
    private readonly NeverReadPolicy _policy;
    private readonly ConcurrentDictionary<string, bool> _reparseAncestorCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<string> _opened = new();
    private readonly ConcurrentQueue<string> _lookedAt = new();
    private int _refused;

    public SafeFileReader(NeverReadPolicy policy, ReadLimits limits)
    {
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        Limits = limits ?? throw new ArgumentNullException(nameof(limits));
    }

    public ReadLimits Limits { get; }

    public NeverReadPolicy Policy => _policy;

    /// <summary>Every path actually opened, in order. The never-read tests assert against this.</summary>
    public IReadOnlyCollection<string> OpenedPaths => _opened;

    /// <summary>
    /// Every path the scan asked about (probed, listed or read), in memory only. The privacy facts are
    /// generated from this, so the published list of places read comes from the code, not from memory.
    /// </summary>
    public IReadOnlyCollection<string> LookedAt => _lookedAt;

    /// <summary>How many requests the never-read list (or the network/ADS rules) turned away.</summary>
    public int RefusedCount => _refused;

    /// <summary>Reads a whole file. A file larger than <paramref name="maxBytes"/> is <see cref="ReadStatus.TooLarge"/>.</summary>
    public FileReadResult ReadAll(string path, int maxBytes) => Read(path, maxBytes, allowPrefix: false);

    /// <summary>Reads at most <paramref name="maxBytes"/> from the start. A longer file is not an error; the result is marked truncated.</summary>
    public FileReadResult ReadPrefix(string path, int maxBytes) => Read(path, maxBytes, allowPrefix: true);

    /// <summary>
    /// Checks a path without reading content: whether it exists, its length, and whether it would be
    /// refused. Used for files whose existence is the finding (the credentials file).
    /// </summary>
    public FileReadResult Probe(string path, bool ignoreNeverRead = false)
    {
        var resolved = Resolve(path, ignoreNeverRead);
        if (resolved.Failure is not null)
        {
            return resolved.Failure;
        }

        return new FileReadResult(resolved.FullPath, ReadStatus.Ok, ReadOnlyMemory<byte>.Empty, resolved.Length);
    }

    /// <summary>
    /// Opens a file for streaming (the global config, which may be large). The caller owns the stream
    /// and must bound what it reads. Returns null with a failure result when the checks refuse it.
    /// </summary>
    public Stream? OpenStream(string path, long maxBytes, out FileReadResult result)
    {
        var resolved = Resolve(path, ignoreNeverRead: false);
        if (resolved.Failure is not null)
        {
            result = resolved.Failure;
            return null;
        }

        try
        {
            var stream = OpenShared(resolved.FullPath);
            if (stream.Length > maxBytes)
            {
                var length = stream.Length;
                stream.Dispose();
                result = new FileReadResult(resolved.FullPath, ReadStatus.TooLarge, ReadOnlyMemory<byte>.Empty, length, $"Larger than the {maxBytes:N0}-byte limit.");
                return null;
            }

            result = new FileReadResult(resolved.FullPath, ReadStatus.Ok, ReadOnlyMemory<byte>.Empty, stream.Length);
            return stream;
        }
        catch (Exception ex) when (IsIoFailure(ex))
        {
            result = FromException(resolved.FullPath, ex);
            return null;
        }
    }

    /// <summary>
    /// Resolves a path the way every read does and reports whether it may be opened. Shared with
    /// <see cref="SafeDirectoryLister"/> so listing and reading apply the same rules.
    /// </summary>
    internal (string FullPath, long Length, FileReadResult? Failure) Resolve(string path, bool ignoreNeverRead, bool expectDirectory = false)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('\0', StringComparison.Ordinal))
        {
            return (path ?? string.Empty, 0, new FileReadResult(path ?? string.Empty, ReadStatus.Failed, ReadOnlyMemory<byte>.Empty, 0, "Invalid path."));
        }

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return (path, 0, new FileReadResult(path, ReadStatus.Failed, ReadOnlyMemory<byte>.Empty, 0, "The path could not be resolved."));
        }

        // A UNC or device path would make Windows contact another machine, or reach a device namespace.
        if (full.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return Refuse(full, "Network and device paths are never opened.");
        }

        // "file.json:stream" reads an alternate data stream; nothing the scanner needs lives in one.
        if (full.IndexOf(':', 2) >= 0)
        {
            return Refuse(full, "Alternate data streams are never opened.");
        }

        full = ExpandShortNames(full);
        _lookedAt.Enqueue(full);

        if (!ignoreNeverRead && _policy.IsRefused(full, out var reason))
        {
            return Refuse(full, reason);
        }

        try
        {
            FileSystemInfo info = expectDirectory ? new DirectoryInfo(full) : new FileInfo(full);
            if (!info.Exists)
            {
                return (full, 0, Missing(full));
            }

            // F8.2a: checked from the attributes alone, before anything opens it.
            if (CloudFiles.NotLocal(info.Attributes, expectDirectory))
            {
                return (full, 0, new FileReadResult(full, ReadStatus.NotDownloaded, ReadOnlyMemory<byte>.Empty, 0, "In OneDrive, not downloaded, so not checked."));
            }

            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) && !CloudFiles.IsPlaceholder(info, _policy.CloudRoots))
            {
                return (full, 0, new FileReadResult(full, ReadStatus.ReparsePoint, ReadOnlyMemory<byte>.Empty, 0, "This is a junction or symbolic link, so it was not followed."));
            }

            if (HasReparseAncestor(full))
            {
                return (full, 0, new FileReadResult(full, ReadStatus.ReparsePoint, ReadOnlyMemory<byte>.Empty, 0, "A folder on the way to this file is a junction or symbolic link, so it was not followed."));
            }

            return (full, info is FileInfo file ? file.Length : 0, null);
        }
        catch (Exception ex) when (IsIoFailure(ex))
        {
            return (full, 0, FromException(full, ex));
        }
    }

    /// <summary>Raised after every file the reader opens. The scan budget counts these.</summary>
    public event Action? FileOpened;

    internal void RecordOpened(string fullPath)
    {
        _opened.Enqueue(fullPath);
        FileOpened?.Invoke();
    }

    /// <summary>
    /// "Not found", unless the folder that should hold it exists but may not be listed: Windows then
    /// reports the file as absent, and a denied folder must be reported, not taken as empty (M7a).
    /// </summary>
    private static FileReadResult Missing(string full)
    {
        var parent = Path.GetDirectoryName(full);
        if (parent is not null && Directory.Exists(parent))
        {
            try
            {
                using var entries = Directory.EnumerateFileSystemEntries(parent).GetEnumerator();
                entries.MoveNext();
            }
            catch (UnauthorizedAccessException)
            {
                return new FileReadResult(full, ReadStatus.AccessDenied, ReadOnlyMemory<byte>.Empty, 0, "The folder holding this file could not be read (access denied).");
            }
            catch (IOException)
            {
            }
        }

        return new FileReadResult(full, ReadStatus.NotFound, ReadOnlyMemory<byte>.Empty, 0);
    }

    private FileReadResult Read(string path, int maxBytes, bool allowPrefix)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        var resolved = Resolve(path, ignoreNeverRead: false);
        if (resolved.Failure is not null)
        {
            return resolved.Failure;
        }

        var full = resolved.FullPath;

        if (!allowPrefix && resolved.Length > maxBytes)
        {
            // Refused from the listing, before a handle exists.
            return new FileReadResult(full, ReadStatus.TooLarge, ReadOnlyMemory<byte>.Empty, resolved.Length, $"Larger than the {maxBytes:N0}-byte limit.");
        }

        try
        {
            using var stream = OpenShared(full);
            var length = stream.Length;

            if (!allowPrefix && length > maxBytes)
            {
                return new FileReadResult(full, ReadStatus.TooLarge, ReadOnlyMemory<byte>.Empty, length, $"Larger than the {maxBytes:N0}-byte limit.");
            }

            // One byte more than the cap, so a file that grew after the length check is caught.
            var buffer = new byte[(int)Math.Min((long)maxBytes + 1, Math.Max(length, 0) + 1)];
            var total = 0;
            while (total < buffer.Length)
            {
                var got = stream.Read(buffer, total, buffer.Length - total);
                if (got <= 0)
                {
                    break;
                }

                total += got;
            }

            if (total == buffer.Length && total <= maxBytes && !allowPrefix)
            {
                // More bytes than the handle reported: the file grew while we read it.
                return new FileReadResult(full, ReadStatus.Failed, ReadOnlyMemory<byte>.Empty, length, "The file changed while it was being read.");
            }

            if (total > maxBytes)
            {
                if (!allowPrefix)
                {
                    return new FileReadResult(full, ReadStatus.TooLarge, ReadOnlyMemory<byte>.Empty, length, $"Larger than the {maxBytes:N0}-byte limit.");
                }

                return new FileReadResult(full, ReadStatus.Ok, buffer.AsMemory(0, maxBytes), length) { Truncated = true };
            }

            return new FileReadResult(full, ReadStatus.Ok, buffer.AsMemory(0, total), length) { Truncated = allowPrefix && length > total };
        }
        catch (Exception ex) when (IsIoFailure(ex))
        {
            return FromException(full, ex);
        }
    }

    private FileStream OpenShared(string full)
    {
        // Read-only, and every kind of sharing, so an agent writing its config mid-scan is never blocked.
        var stream = new FileStream(full, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.ReadWrite | FileShare.Delete,
            Options = FileOptions.SequentialScan,
            BufferSize = 0,
        });

        RecordOpened(full);
        return stream;
    }

    private (string, long, FileReadResult?) Refuse(string full, string reason)
    {
        Interlocked.Increment(ref _refused);
        return (full, 0, new FileReadResult(full, ReadStatus.Refused, ReadOnlyMemory<byte>.Empty, 0, reason));
    }

    private bool HasReparseAncestor(string full)
    {
        var parent = Path.GetDirectoryName(full);
        while (!string.IsNullOrEmpty(parent))
        {
            var roots = _policy.CloudRoots;
            var isReparse = _reparseAncestorCache.GetOrAdd(parent, p =>
            {
                try
                {
                    // A OneDrive folder on the way is a placeholder, not a link (F8.2a).
                    var info = new DirectoryInfo(p);
                    return info.Exists && info.Attributes.HasFlag(FileAttributes.ReparsePoint) && !CloudFiles.IsPlaceholder(info, roots);
                }
                catch (Exception ex) when (IsIoFailure(ex))
                {
                    return false;
                }
            });

            if (isReparse)
            {
                return true;
            }

            parent = Path.GetDirectoryName(parent);
        }

        return false;
    }

    /// <summary>
    /// Expands 8.3 short names ("PROJEC~1") to long names, so a short alias cannot slip a never-read
    /// folder past the list. Windows matches a short name in a directory listing and returns the long
    /// name, which is used here. Segments that do not exist are left as they are.
    /// </summary>
    private static string ExpandShortNames(string full)
    {
        if (!full.Contains('~', StringComparison.Ordinal))
        {
            return full;
        }

        var root = Path.GetPathRoot(full) ?? string.Empty;
        var segments = full[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        var current = root;

        foreach (var segment in segments)
        {
            var next = segment;
            if (segment.Contains('~', StringComparison.Ordinal) && !segment.Contains('*', StringComparison.Ordinal) && !segment.Contains('?', StringComparison.Ordinal))
            {
                try
                {
                    var match = new DirectoryInfo(current).EnumerateFileSystemInfos(segment).FirstOrDefault();
                    if (match is not null)
                    {
                        next = match.Name;
                    }
                }
                catch (Exception ex) when (IsIoFailure(ex))
                {
                    // Leave it; the open will fail or the policy will match on what we have.
                }
            }

            current = Path.Combine(current, next);
        }

        return current;
    }

    private static FileReadResult FromException(string full, Exception ex) => ex switch
    {
        FileNotFoundException or DirectoryNotFoundException => new FileReadResult(full, ReadStatus.NotFound, ReadOnlyMemory<byte>.Empty, 0),
        UnauthorizedAccessException => new FileReadResult(full, ReadStatus.AccessDenied, ReadOnlyMemory<byte>.Empty, 0, "Access was denied."),
        IOException io when (io.HResult & 0xFFFF) is 32 or 33 => new FileReadResult(full, ReadStatus.Locked, ReadOnlyMemory<byte>.Empty, 0, "Another program has the file locked."),

        // Fixed text only: an exception message can quote content or paths we do not want echoed.
        _ => new FileReadResult(full, ReadStatus.Failed, ReadOnlyMemory<byte>.Empty, 0, "The file could not be read."),
    };

    private static bool IsIoFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or NotSupportedException;
}
