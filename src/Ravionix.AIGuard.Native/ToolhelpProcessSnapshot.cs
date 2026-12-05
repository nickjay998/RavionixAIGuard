using System.Runtime.InteropServices;
using Ravionix.AIGuard.Core.Processes;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Diagnostics.ToolHelp;
using Windows.Win32.System.Threading;

namespace Ravionix.AIGuard.Native;

/// <summary>
/// A point-in-time list of processes, read-only.
/// <para>
/// Toolhelp gives name, id and parent id for every process without opening any of them. For the image
/// path, each process is opened with PROCESS_QUERY_LIMITED_INFORMATION only, which Windows grants to
/// an unelevated user for most of their own processes and which allows nothing beyond querying basic
/// facts: no memory reads, no termination, no thread or handle access. Every handle is closed at once.
/// Processes that refuse are listed without a path. Nothing here starts, stops or changes a process.
/// </para>
/// </summary>
public sealed class ToolhelpProcessSnapshot(bool imagePaths = true) : IProcessSnapshot
{
    private const int MaxProcesses = 20_000;

    public IReadOnlyList<RunningProcess> Capture()
    {
        var result = new List<RunningProcess>();

        using var snapshot = PInvoke.CreateToolhelp32Snapshot_SafeHandle(CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS, 0);
        if (snapshot.IsInvalid)
        {
            return result;
        }

        var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
        if (!PInvoke.Process32FirstW(snapshot, ref entry))
        {
            return result;
        }

        do
        {
            var name = ExeName(ref entry);
            // F10: Watch mode's 5-second look needs names and parents only, so it opens no process at all.
            result.Add(new RunningProcess((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, name, imagePaths ? ImagePath(entry.th32ProcessID) : null));
        }
        while (result.Count < MaxProcesses && PInvoke.Process32NextW(snapshot, ref entry));

        return result;
    }

    private static unsafe string ExeName(ref PROCESSENTRY32W entry)
    {
        fixed (char* name = &entry.szExeFile.Value[0])
        {
            return new string(name);
        }
    }

    private static unsafe string? ImagePath(uint processId)
    {
        if (processId == 0)
        {
            return null;
        }

        // The ONLY access right this product ever requests on another process.
        var handle = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
        if (handle.IsNull)
        {
            return null;
        }

        try
        {
            const int capacity = 1024;
            var buffer = stackalloc char[capacity];
            uint size = capacity;
            return PInvoke.QueryFullProcessImageName(handle, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, new PWSTR(buffer), &size)
                ? new string(buffer, 0, (int)size)
                : null;
        }
        finally
        {
            PInvoke.CloseHandle(handle);
        }
    }
}
