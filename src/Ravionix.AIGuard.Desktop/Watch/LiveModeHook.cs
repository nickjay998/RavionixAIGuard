using System.IO;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F27b: the command Claude Code runs for Live mode watch. The installed app is reached through its App Execution
/// Alias, aiguard-hook.exe, a stable name Windows keeps pointing at the package (the manifest declares it). A copy
/// that isn't installed (a developer build) uses the helper's full path beside the app, in quotes so a space in the
/// path is safe. The scan compares hooks against exactly this string.
/// </summary>
public static class LiveModeHook
{
    public const string ExeName = "aiguard-hook.exe";

    public static string Command { get; } = AIGuard.Protection.PackageIdentity.Exists()
        ? ExeName
        : "\"" + Path.Combine(AppContext.BaseDirectory, ExeName) + "\"";
}
