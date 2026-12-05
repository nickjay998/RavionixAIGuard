using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.LibraryLoader;
using Windows.Win32.System.SystemServices;
using Windows.Win32.System.Threading;

namespace Ravionix.AIGuard.Native;

/// <summary>One step of <see cref="StartupHardening.Apply"/>: whether Windows took it, and the Win32 error if not.</summary>
public sealed record HardeningStep(string Name, bool Applied, int Error);

/// <summary>What Windows reports back for this process's policies.</summary>
public sealed record MitigationReadBack(
    bool NoRemoteImages,
    bool NoLowMandatoryLabelImages,
    bool PreferSystem32Images,
    bool StrictHandleCheck,
    bool ExtensionPointsDisabled);

/// <summary>
/// F22c (Advisor, owner-approved 2026-10-28; design note section 46): the first thing the desktop app does, before any
/// window, theme or other DLL. Where DLLs may come from: the app's folder, System32 and nothing else (not the current
/// folder or PATH). Which images Windows will load: none from a network share or a low-integrity place, and System32's
/// copy first. An invalid handle stops the app rather than letting it touch the wrong object. Old add-in points that
/// put code into every process (AppInit DLLs, global window hooks, Winsock LSPs, legacy IMEs) are switched off.
/// Not ACG and not Microsoft-signed-only: .NET makes code at run time, and the app loads its own DLLs.
/// Each step is separate: one that fails is reported, never thrown, and the app starts anyway.
/// </summary>
public static class StartupHardening
{
    /// <summary>GetCurrentProcess() is documented to return this pseudo-handle; using it keeps that function off the list.</summary>
    private static readonly HANDLE CurrentProcess = new(-1);

    public static IReadOnlyList<HardeningStep> Apply()
    {
        return
        [
            Step("DLLs only from the app and System32", () => PInvoke.SetDefaultDllDirectories(LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)),
            Step("No DLLs from the current folder", () => PInvoke.SetDllDirectory(string.Empty)),
            Step("No images from shares or low-integrity places", () =>
            {
                var policy = new PROCESS_MITIGATION_IMAGE_LOAD_POLICY { NoRemoteImages = true, NoLowMandatoryLabelImages = true, PreferSystem32Images = true };
                return Set(PROCESS_MITIGATION_POLICY.ProcessImageLoadPolicy, ref policy);
            }),
            Step("Invalid handles stop the app", () =>
            {
                var policy = new PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY { RaiseExceptionOnInvalidHandleReference = true, HandleExceptionsPermanentlyEnabled = true };
                return Set(PROCESS_MITIGATION_POLICY.ProcessStrictHandleCheckPolicy, ref policy);
            }),
            Step("Old add-in points off", () =>
            {
                var policy = new PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY { DisableExtensionPoints = true };
                return Set(PROCESS_MITIGATION_POLICY.ProcessExtensionPointDisablePolicy, ref policy);
            }),
        ];
    }

    /// <summary>The policies as Windows holds them for this process now. A policy it can't read counts as off.</summary>
    public static MitigationReadBack ReadBack()
    {
        var image = Get<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(PROCESS_MITIGATION_POLICY.ProcessImageLoadPolicy);
        var handles = Get<PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY>(PROCESS_MITIGATION_POLICY.ProcessStrictHandleCheckPolicy);
        var extensions = Get<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(PROCESS_MITIGATION_POLICY.ProcessExtensionPointDisablePolicy);
        return new(
            image.NoRemoteImages,
            image.NoLowMandatoryLabelImages,
            image.PreferSystem32Images,
            handles.RaiseExceptionOnInvalidHandleReference,
            extensions.DisableExtensionPoints);
    }

    private static HardeningStep Step(string name, Func<BOOL> apply)
    {
        try
        {
            return apply() ? new(name, true, 0) : new(name, false, Marshal.GetLastPInvokeError());
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
        {
            // An older Windows without the function: reported, and the app starts anyway.
            return new(name, false, ex.HResult);
        }
    }

    private static unsafe BOOL Set<T>(PROCESS_MITIGATION_POLICY which, ref T policy)
        where T : unmanaged
    {
        fixed (T* p = &policy)
        {
            return PInvoke.SetProcessMitigationPolicy(which, p, (nuint)sizeof(T));
        }
    }

    private static unsafe T Get<T>(PROCESS_MITIGATION_POLICY which)
        where T : unmanaged
    {
        T policy = default;
        return PInvoke.GetProcessMitigationPolicy(CurrentProcess, which, &policy, (nuint)sizeof(T)) ? policy : default;
    }
}
