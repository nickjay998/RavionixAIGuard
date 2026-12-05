using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Ravionix.AIGuard.Core.Account;
using Ravionix.AIGuard.Core.Watch;
using Windows.Win32.Security;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Threading;

namespace Ravionix.AIGuard.Native;

/// <summary>
/// F10 (Advisor-approved 2026-10-20, design note section 32): how a new agent process was started, read from its
/// command line, under these rules:
/// <list type="bullet">
/// <item>Only a process <see cref="LaunchFlags.Worth"/> reading (an agent's own program, or node.exe started by a
/// shell, terminal host or editor), and only one in this user's own Windows session. That is the ownership check:
/// <c>ProcessIdToSessionId</c> works on the process id alone, and an unelevated user cannot open other users'
/// processes anyway.</item>
/// <item>The handle is opened with PROCESS_QUERY_LIMITED_INFORMATION, the only right this product asks for, used
/// for this one query and closed at once. No process memory is read.</item>
/// <item>The command line comes from <c>NtQueryInformationProcess</c> with ProcessCommandLineInformation (60), an
/// information class Microsoft does not document. If it fails in any way, the result is
/// <see cref="LaunchStatus.NotChecked"/> and the Watch panel says "Couldn't read how this agent was started".</item>
/// <item>The text is matched in place: first whether it is an agent at all (the program, or one of four npm package
/// names), and if not, the buffer is zeroed and dropped. Only for an agent are the known flags picked out, as
/// <see cref="LaunchFlags"/>' own constants. Nothing from the buffer is copied into a string, and the buffer is
/// zeroed before it is let go, on every path.</item>
/// </list>
/// </summary>
public sealed class CommandLineLaunchReader : ILaunchReader
{
    /// <summary>ProcessCommandLineInformation: a UNICODE_STRING followed by the text. Undocumented.</summary>
    private const int ProcessCommandLineInformation = 60;

    /// <summary>Longer command lines are not read (Windows allows 32,767 characters).</summary>
    private const uint MaxBytes = 70_000;

    /// <summary>ERROR_ACCESS_DENIED (5), from winerror.h.</summary>
    private const int ErrorAccessDenied = 5;

    private readonly uint? _session = SessionOf((uint)Environment.ProcessId);

    public LaunchRead Read(int processId, string image, string? parentImage)
    {
        if (processId <= 0 || !LaunchFlags.Worth(image, parentImage) || _session is not { } mine || SessionOf((uint)processId) != mine)
        {
            return LaunchRead.Skipped;
        }

        var handle = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)processId);
        if (handle.IsNull)
        {
            return LaunchRead.NotChecked;
        }

        try
        {
            return ReadOpen(handle, image);
        }
        finally
        {
            PInvoke.CloseHandle(handle);
        }
    }

    /// <summary>For tests: the same read without <see cref="LaunchFlags.Worth"/>, still only in this user's session.</summary>
    internal LaunchRead ReadAny(int processId, string image)
    {
        if (_session is not { } mine || SessionOf((uint)processId) != mine)
        {
            return LaunchRead.Skipped;
        }

        var handle = PInvoke.OpenProcess(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)processId);
        if (handle.IsNull)
        {
            return LaunchRead.NotChecked;
        }

        try
        {
            return ReadOpen(handle, image);
        }
        finally
        {
            PInvoke.CloseHandle(handle);
        }
    }

    private static unsafe LaunchRead ReadOpen(HANDLE handle, string image)
    {
        uint needed = 0;
        _ = Windows.Wdk.PInvoke.NtQueryInformationProcess(handle, (Windows.Wdk.System.Threading.PROCESSINFOCLASS)ProcessCommandLineInformation, null, 0, &needed);
        if (needed < (uint)sizeof(CommandLineHeader) || needed > MaxBytes)
        {
            return LaunchRead.NotChecked;
        }

        var buffer = new byte[needed];
        try
        {
            fixed (byte* start = buffer)
            {
                var status = Windows.Wdk.PInvoke.NtQueryInformationProcess(handle, (Windows.Wdk.System.Threading.PROCESSINFOCLASS)ProcessCommandLineInformation, start, needed, &needed);
                if (status.SeverityCode == NTSTATUS.Severity.Error || status.SeverityCode == NTSTATUS.Severity.Warning)
                {
                    return LaunchRead.NotChecked;
                }

                // The text must lie inside the buffer we own; anything else is not trusted.
                var header = (CommandLineHeader*)start;
                var text = (byte*)header->Buffer;
                if (text < start + sizeof(CommandLineHeader) || text + header->Length > start + buffer.Length || header->Length % 2 != 0)
                {
                    return LaunchRead.NotChecked;
                }

                var line = new ReadOnlySpan<char>(text, header->Length / 2);
                if (LaunchFlags.AgentOf(image, line) is not { } agent)
                {
                    return LaunchRead.NotAgent;
                }

                return new LaunchRead(LaunchStatus.Read, LaunchFlags.Read(agent, LaunchFlags.Flags(line))) { Elevation = ElevationOf(handle) };
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// F12 (Advisor-approved 2026-10-21, a scoped exception to the F10 "no other call on the handle" rule): whether the
    /// agent runs as administrator. Only for a process already known to be an agent; OpenProcessToken with TOKEN_QUERY
    /// alone, GetTokenInformation with TokenElevation alone, the token closed at once. A token this non-elevated app
    /// may not open is how an elevated process looks from here, so that is "probably elevated" (inferred).
    /// https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation
    /// </summary>
    private static unsafe Elevation ElevationOf(HANDLE process)
    {
        HANDLE token;
        if (!PInvoke.OpenProcessToken(process, TOKEN_ACCESS_MASK.TOKEN_QUERY, &token))
        {
            return Marshal.GetLastPInvokeError() == ErrorAccessDenied ? Elevation.ProbablyElevated : Elevation.Unknown;
        }

        try
        {
            uint elevated = 0;
            uint length = 0;
            return PInvoke.GetTokenInformation(token, TOKEN_INFORMATION_CLASS.TokenElevation, &elevated, sizeof(uint), &length)
                ? elevated != 0 ? Elevation.Elevated : Elevation.NotElevated
                : Elevation.Unknown;
        }
        finally
        {
            PInvoke.CloseHandle(token);
        }
    }

    private static uint? SessionOf(uint processId) => PInvoke.ProcessIdToSessionId(processId, out var session) ? session : null;

    /// <summary>The UNICODE_STRING at the start of the result: the text's length in bytes, then where it is.</summary>
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct CommandLineHeader
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }
}
