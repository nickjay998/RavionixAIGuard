using Ravionix.AIGuard.Desktop.ViewModels;

namespace Ravionix.AIGuard.Desktop.Robot;

/// <summary>
/// F28: a Live mode session's folder as the user reads it. The hook folds the profile folder to %USERPROFILE% on its way
/// in; here it is put back, the profile folder itself reads "your user folder (C:\Users\…)", and a long path is shortened
/// in the middle so it is never broken across lines (E:\AI-PROJECTS\…\RavionixAIGuard). The full path goes in a tooltip.
/// </summary>
public static class LiveFolders
{
    /// <summary>The most characters a folder takes in the robot's bubble.</summary>
    public const int BubbleWidth = 40;

    private const string Profile = "%USERPROFILE%";

    /// <summary>The full folder, with the profile folder put back and Windows slashes.</summary>
    public static string Full(string folder, string profile)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(profile);
        var path = folder.Replace('/', '\\');
        return path.StartsWith(Profile, StringComparison.OrdinalIgnoreCase) && (path.Length == Profile.Length || path[Profile.Length] == '\\')
            ? profile.TrimEnd('\\') + path[Profile.Length..]
            : path;
    }

    /// <summary>"your user folder (C:\Users\me)", or the folder shortened in the middle to <paramref name="max"/> characters.</summary>
    public static string Shortened(string folder, string profile, int max = BubbleWidth)
    {
        var full = Full(folder, profile);
        return string.Equals(full.TrimEnd('\\'), profile.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
            ? $"your user folder ({PathText.Middle(profile.TrimEnd('\\'), max)})"
            : PathText.Middle(full, max);
    }
}
