using System.ComponentModel;
using System.Windows;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F10, kept by F21b: with Watch on, closing the window only hides it (AI Guard keeps watching from the notification
/// area, and the desktop robot stays); a real quit, or Watch off, closes it. The app ends with its main window
/// (ShutdownMode.OnMainWindowClose), so a cancelled close never ends the app, and the robot can't keep it running.
/// </summary>
public static class CloseToTray
{
    /// <param name="keepRunning">True while closing should only hide the window: Watch on, and not quitting.</param>
    /// <param name="hidden">Runs after the window was hidden instead of closed.</param>
    public static void Attach(Window window, Func<bool> keepRunning, Action hidden)
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentNullException.ThrowIfNull(keepRunning);
        ArgumentNullException.ThrowIfNull(hidden);
        window.Closing += (_, args) => OnClosing(window, args, keepRunning, hidden);
    }

    private static void OnClosing(Window window, CancelEventArgs args, Func<bool> keepRunning, Action hidden)
    {
        if (!keepRunning())
        {
            return;
        }

        args.Cancel = true;
        window.Hide();
        hidden();
    }
}
