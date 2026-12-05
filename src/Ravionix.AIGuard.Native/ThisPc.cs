using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Native;

/// <summary>
/// The real scanner for this user, shared by the command line and the desktop app: the never-read
/// policy, the real registry (read-only), the read-only process snapshot, the offline signature check
/// and the persisted fingerprint salt.
/// </summary>
public static class ThisPc
{
    public static MachineScanResult Scan(ScanEnvironment environment, MachineScanRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(request);

        var reader = new SafeFileReader(new NeverReadPolicy(environment), ReadLimits.Default);
        var salt = new FileFingerprintSalt(Path.Combine(environment.LocalAppData, "RavionixAIGuard"));
        var registry = new WindowsPolicyRegistry();
        return new MachineScanner(environment, reader, registry, new ToolhelpProcessSnapshot(), salt, new WinTrustSignatureVerifier(),
                account: new WindowsAccountProbe(environment, registry, new CommandLineLaunchReader()))
            .Scan(request, cancellationToken);
    }
}
