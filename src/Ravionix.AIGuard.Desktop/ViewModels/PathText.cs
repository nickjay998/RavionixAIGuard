namespace Ravionix.AIGuard.Desktop.ViewModels;

/// <summary>Paths shortened for a card (F8.1). The full path is always in the tooltip.</summary>
public static class PathText
{
    private const string Gap = "…";

    /// <summary>
    /// Shortens a path in the middle, keeping its start (the drive and first folder) and as much of its end as fits,
    /// so the file name is always shown: "C:\Users\…\Microsoft VS Code\Code.exe". A path that fits is unchanged.
    /// </summary>
    public static string Middle(string path, int max)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (path.Length <= max)
        {
            return path;
        }

        var parts = path.Split('\\');
        if (parts.Length < 3)
        {
            return path[..Math.Max(1, max - 1)] + Gap;
        }

        var head = parts[0] + "\\" + parts[1] + "\\" + Gap;
        var tail = "\\" + parts[^1];
        for (var i = parts.Length - 2; i >= 2; i--)
        {
            var longer = "\\" + parts[i] + tail;
            if (head.Length + longer.Length > max)
            {
                break;
            }

            tail = longer;
        }

        // A file name too long for the space keeps its end, where the extension is.
        return head.Length + tail.Length <= max ? head + tail : Gap + path[^Math.Max(1, max - 1)..];
    }
}
