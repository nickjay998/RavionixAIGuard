using System.Diagnostics;

namespace Ravionix.AIGuard.Core.Tests.Support;

/// <summary>Directory junctions for tests, made with cmd's mklink (tests may start processes; the product may not).</summary>
public static class Links
{
    public static bool TryCreateJunction(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var process = Process.Start(new ProcessStartInfo("cmd.exe")
        {
            ArgumentList = { "/c", "mklink", "/J", link, target },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        });
        process!.WaitForExit();
        return process.ExitCode == 0 && Directory.Exists(link);
    }
}
