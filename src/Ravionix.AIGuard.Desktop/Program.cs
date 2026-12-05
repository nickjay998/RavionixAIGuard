using System.Diagnostics;
using Ravionix.AIGuard.Native;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// The app's entry point (StartupObject in the project), in place of the one WPF generates, so that F22c's startup
/// hardening is the very first thing that runs: before the App object, any window, theme or DLL the app loads itself.
/// A step Windows refuses is noted once (debugger output and the Protection page) and never stops the app.
/// </summary>
public static class Program
{
    /// <summary>What <see cref="StartupHardening.Apply"/> did in this run, for the Protection page.</summary>
    public static IReadOnlyList<HardeningStep> Hardening { get; private set; } = [];

    [STAThread]
    public static void Main()
    {
        Hardening = StartupHardening.Apply();
        foreach (var step in Hardening.Where(s => !s.Applied))
        {
            Trace.WriteLine($"Startup hardening: \"{step.Name}\" was not applied (Win32 error {step.Error}).");
        }

        var app = new App();
        app.Run();
    }
}
