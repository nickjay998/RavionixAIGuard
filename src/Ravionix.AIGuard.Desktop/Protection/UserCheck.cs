using Ravionix.AIGuard.Core.Views;
using Ravionix.AIGuard.Desktop.ViewModels;
using Windows.Security.Credentials.UI;

namespace Ravionix.AIGuard.Desktop.Protection;

/// <summary>
/// F11: Windows Hello (the face, fingerprint or PIN the user set up) for every action that makes things less safe.
/// A desktop app asks through UserConsentVerifierInterop.RequestVerificationForWindowAsync with its window, which
/// Windows 11 (build 22000) and later have. On older Windows, or when Hello is not set up, the fallback is a typed
/// confirmation in the app's own dialog with "Set up Windows Hello for stronger protection": the Windows credential
/// prompt (CredUIPromptForWindowsCredentials) would be a new native function, which is a design change, so it is not
/// used. The prompt text is masked, though no prompt is built from a secret.
/// https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync
/// </summary>
public sealed class WindowsHelloCheck(Func<IntPtr> window, Func<string, bool> typedConfirm) : IUserCheck
{
    public async Task<CheckOutcome> ConfirmAsync(string reason)
    {
        var message = PermissionText.Mask(reason, out _);
        if (await HelloAvailableAsync())
        {
            try
            {
                var result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(window(), message);
                if (result == UserConsentVerificationResult.Verified)
                {
                    return CheckOutcome.Confirmed;
                }

                // Hello went away in the meantime: the typed confirmation, as when it was never there.
                if (result is not (UserConsentVerificationResult.DeviceNotPresent or UserConsentVerificationResult.NotConfiguredForUser))
                {
                    return CheckOutcome.NotConfirmed;
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or ArgumentException)
            {
                return CheckOutcome.NotConfirmed;
            }
        }

        return typedConfirm(message) ? CheckOutcome.ConfirmedByTyping : CheckOutcome.NotConfirmed;
    }

    public async Task<string> StatusAsync() => await HelloAvailableAsync()
        ? "Windows Hello is on: less safe changes ask for your face, fingerprint or PIN."
        : OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)
            ? "Windows Hello is not set up, so less safe changes ask you to type a word."
            : "This version of Windows can't show the Windows Hello prompt to this app, so less safe changes ask you to type a word.";

    public Task<bool> HelloReadyAsync() => HelloAvailableAsync();

    private static async Task<bool> HelloAvailableAsync()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
        {
            return false;
        }

        try
        {
            return await UserConsentVerifier.CheckAvailabilityAsync() == UserConsentVerifierAvailability.Available;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return false;
        }
    }
}
