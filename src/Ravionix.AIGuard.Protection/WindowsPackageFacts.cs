using Windows.ApplicationModel;

namespace Ravionix.AIGuard.Protection;

/// <summary>
/// F16: the running package as Windows sees it, through <c>Windows.ApplicationModel.Package.Current</c> (already used
/// for the startup task, F10). Read-only: nothing here changes the package or starts anything.
/// https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.package.verifycontentintegrityasync
/// https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.packagesignaturekind
/// </summary>
public sealed class WindowsPackageFacts : IPackageFacts
{
    private readonly Package? _package = Current();

    public bool HasIdentity => _package is not null;

    public PackageSignature Signature => _package?.SignatureKind switch
    {
        PackageSignatureKind.Developer => PackageSignature.Developer,
        PackageSignatureKind.Enterprise => PackageSignature.Enterprise,
        PackageSignatureKind.Store => PackageSignature.Store,
        PackageSignatureKind.System => PackageSignature.System,
        _ => PackageSignature.None,
    };

    public string? FamilyName => _package?.Id.FamilyName;

    public async Task<bool> ContentIntactAsync() =>
        _package is not null && await _package.VerifyContentIntegrityAsync();

    private static Package? Current()
    {
        if (!PackageIdentity.Exists())
        {
            return null;
        }

        try
        {
            return Package.Current;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }
}

/// <summary>Whether this run is the installed (packaged) app: Windows gives it a package identity.</summary>
public static class PackageIdentity
{
    public static bool Exists()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 17763))
        {
            return false;
        }

        try
        {
            return Package.Current.Id is not null;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }
}

/// <summary>
/// F16: the package family names we publish under. Family name = package name + "_" + a hash of the publisher, so a
/// copy re-signed by anyone else does not match. OWNER ACTION (docs/signing.md): add the Store family name from Partner
/// Center (Product identity → Package family name) and the one for our own download (signed with Azure Artifact
/// Signing) once each exists. Until then every installed package is refused: the check fails closed.
/// </summary>
public static class ExpectedPackage
{
    public static IReadOnlyCollection<string> FamilyNames { get; } = [];
}
