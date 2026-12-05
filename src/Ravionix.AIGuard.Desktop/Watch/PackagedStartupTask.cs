using Ravionix.AIGuard.Desktop.ViewModels;
using Windows.ApplicationModel;
using Windows.ApplicationModel.Activation;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F10: "Start with Windows" through the MSIX StartupTask "AIGuardWatch" (declared disabled in the manifest), so
/// Windows' own Startup apps page controls it too. No Run key. Only in the installed app; null elsewhere.
/// </summary>
public sealed class PackagedStartupTask : IStartupTask
{
    public const string TaskId = "AIGuardWatch";

    private readonly StartupTask _task;

    private PackagedStartupTask(StartupTask task) => _task = task;

    public bool Enabled => _task.State is StartupTaskState.Enabled or StartupTaskState.EnabledByPolicy;

    public static async Task<IStartupTask?> FindAsync()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763) || !HasIdentity())
        {
            return null;
        }

        try
        {
            return new PackagedStartupTask(await StartupTask.GetAsync(TaskId));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return null;
        }
    }

    public async Task<bool> TrySetAsync(bool enabled)
    {
        if (!enabled)
        {
            _task.Disable();
            return !Enabled;
        }

        // Windows decides: the user may have turned it off in Settings, and then only Settings can turn it on.
        var state = await _task.RequestEnableAsync();
        return state is StartupTaskState.Enabled or StartupTaskState.EnabledByPolicy;
    }

    /// <summary>Whether this run is the installed (packaged) app. F23: the one check, in the protection assembly.</summary>
    public static bool HasIdentity() => AIGuard.Protection.PackageIdentity.Exists();

    /// <summary>Started by Windows at sign-in: the app starts in the notification area, without its window.</summary>
    public static bool StartedAtSignIn()
    {
        if (!HasIdentity())
        {
            return false;
        }

        try
        {
            return AppInstance.GetActivatedEventArgs()?.Kind == ActivationKind.StartupTask;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return false;
        }
    }
}
