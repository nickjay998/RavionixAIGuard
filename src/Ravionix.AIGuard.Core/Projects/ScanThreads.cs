using System.Runtime.ExceptionServices;

namespace Ravionix.AIGuard.Core.Projects;

/// <summary>
/// F25c: runs scan work on AI Guard's own dedicated threads at below-normal processor priority, so a scan leaves the PC
/// responsive. F25d (owner's PC, 2026-10-29): only the processor priority is lowered. Windows' background mode also lowers
/// disk priority, and with other programs using the disk it read about one small file every 7 seconds (300 files: 0.1 to
/// 2 s normally, 5 to 7 in 45 s in background mode), so a scan sat on one stage for minutes. It is not used.
/// </summary>
public static class ScanThreads
{
    /// <summary>Runs each piece of work on its own dedicated thread and waits for all; the first failure is rethrown here.</summary>
    public static void RunAll(IReadOnlyList<Action> work, string name)
    {
        ArgumentNullException.ThrowIfNull(work);
        var failures = new ExceptionDispatchInfo?[work.Count];
        var threads = new Thread[work.Count];
        for (var i = 0; i < work.Count; i++)
        {
            var slot = i;
            threads[i] = new Thread(() =>
            {
                try
                {
                    work[slot]();
                }
#pragma warning disable CA1031 // Caught only to hand it to the caller's thread, where it is rethrown unchanged.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    failures[slot] = ExceptionDispatchInfo.Capture(ex);
                }
            })
            {
                IsBackground = true,
                Priority = ThreadPriority.BelowNormal,
                Name = name,
            };
        }

        foreach (var thread in threads)
        {
            thread.Start();
        }

        foreach (var thread in threads)
        {
            thread.Join();
        }

        // A cancellation is rethrown in preference to anything it caused on the other threads.
        (failures.FirstOrDefault(f => f?.SourceException is OperationCanceledException) ?? failures.FirstOrDefault(f => f is not null))?.Throw();
    }

    /// <summary>Runs one piece of work on a dedicated thread and returns its result.</summary>
    public static T Run<T>(Func<T> work, string name)
    {
        ArgumentNullException.ThrowIfNull(work);
        T result = default!;
        RunAll([() => result = work()], name);
        return result;
    }
}
