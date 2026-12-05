namespace Ravionix.AIGuard.Core.IO;

/// <summary>
/// OneDrive and other cloud placeholders (F8.2a). Every file and folder OneDrive manages is a reparse point,
/// and one that is online-only downloads when it is opened (promise 4: no network). The attributes come with
/// the listing, so what is not on the PC is known before anything is opened:
/// FILE_ATTRIBUTE_RECALL_ON_OPEN (a folder that downloads when listed), FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
/// (a file that downloads when read), and FILE_ATTRIBUTE_OFFLINE. Values from
/// https://learn.microsoft.com/windows/win32/fileio/file-attribute-constants.
/// </summary>
public static class CloudFiles
{
    public const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;

    public const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;

    /// <summary>True when opening it (a file) or listing it (a folder) would fetch it from somewhere else.</summary>
    public static bool NotLocal(FileAttributes attributes, bool directory) =>
        (attributes & (FileAttributes.Offline | (directory ? RecallOnOpen : RecallOnDataAccess))) != 0;

    /// <summary>The path is one of the cloud roots or inside one.</summary>
    public static bool IsUnder(string path, IReadOnlyList<string> roots)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(roots);
        foreach (var root in roots)
        {
            var trimmed = Path.TrimEndingDirectorySeparator(root);
            // A drive root ("D:\") keeps its separator when trimmed, so anything starting with it is inside it.
            if (trimmed.Length > 0 && path.StartsWith(trimmed, StringComparison.OrdinalIgnoreCase)
                && (path.Length == trimmed.Length || path[trimmed.Length] is '\\' or '/' || trimmed[^1] is '\\' or '/'))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// A reparse point inside a cloud root that is not a link (no symbolic-link or junction target) is the cloud
    /// service's own placeholder, and reads like any file. Links are still never followed, wherever they are.
    /// Call only after <see cref="NotLocal"/> is false: reading the link target opens the entry (as a reparse
    /// point, which does not download it).
    /// </summary>
    public static bool IsPlaceholder(FileSystemInfo entry, IReadOnlyList<string> roots)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!IsUnder(entry.FullName, roots))
        {
            return false;
        }

        try
        {
            return entry.LinkTarget is null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
