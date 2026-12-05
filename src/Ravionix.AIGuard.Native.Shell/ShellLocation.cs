using Windows.Win32;
using Windows.Win32.UI.Shell.Common;

namespace Ravionix.AIGuard.Native.Shell;

/// <summary>
/// "Open file location" (M6c, brief promise 3). Asks the File Explorer already running for this user
/// to open a window on the folder with the item selected. This app starts no process; Explorer may
/// open a window in its own existing process.
/// <para>
/// Only for a path that exists, is local and absolute (no network, device or alternate-stream path),
/// is already in its fully resolved form, and passes through no link or junction. Anything else is
/// refused before any native call, and the caller shows the location as text instead.
/// </para>
/// </summary>
public sealed class ShellLocation(Func<string, bool> open)
{
    private readonly Func<string, bool> _open = open ?? throw new ArgumentNullException(nameof(open));

    /// <summary>The real opener, through the shell.</summary>
    public static ShellLocation Default { get; } = new(OpenInExplorer);

    public (bool Opened, string? Reason) TryOpen(string path)
    {
        var refusal = Refusal(path);
        if (refusal is not null)
        {
            return (false, refusal);
        }

        return _open(path) ? (true, null) : (false, "File Explorer did not open it.");
    }

    /// <summary>Null when the path may be opened; otherwise why not.</summary>
    internal static string? Refusal(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || path.Contains('/', StringComparison.Ordinal))
        {
            return "it is not a local file or folder.";
        }

        if (path.IndexOf(':', 2) >= 0)
        {
            return "it is not a plain file path.";
        }

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return "it is not a plain file path.";
        }

        if (!string.Equals(full.TrimEnd('\\'), path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            return "the path is not in its plain, resolved form.";
        }

        FileSystemInfo item = File.Exists(full) ? new FileInfo(full) : new DirectoryInfo(full);
        if (!item.Exists)
        {
            return "it no longer exists.";
        }

        // Neither the item nor any folder above it may be a link: what opens must be what was found.
        for (FileSystemInfo? current = item; current is not null; current = current is FileInfo file ? file.Directory : ((DirectoryInfo)current).Parent)
        {
            if (current.FullName.Length > 3 && current.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return "it is reached through a link or junction.";
            }
        }

        return null;
    }

    /// <summary>
    /// The shell call. Must run on the STA UI thread, where the CLR has already initialised COM; on any
    /// other thread it does nothing. The item ID list is always freed.
    /// </summary>
    public static unsafe bool OpenInExplorer(string path)
    {
        if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA)
        {
            return false;
        }

        ITEMIDLIST* item = PInvoke.ILCreateFromPath(path);
        if (item is null)
        {
            return false;
        }

        try
        {
            return PInvoke.SHOpenFolderAndSelectItems(item, 0, null, 0).Succeeded;
        }
        finally
        {
            PInvoke.ILFree(item);
        }
    }
}
