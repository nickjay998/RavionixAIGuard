using Ravionix.AIGuard.Core;

namespace Ravionix.AIGuard.Protection;

/// <summary>
/// F16: AI Guard checks itself before it shows anything, reads anything or watches anything. In the installed (MSIX)
/// app, Windows hashes every file against the signed block map (<c>VerifyContentIntegrityAsync</c>); that says the
/// files are unchanged but not whose they are, so the signature kind and the package family name (which carries the
/// publisher) are checked too. Any failure, including Windows not answering, means the app does not run: results from a
/// changed app can't be trusted. A run outside a package has nothing to check: a Debug build says so and runs as a
/// developer build; F23: a Release build refuses (<see cref="SelfCheckState.Unpackaged"/>).
/// </summary>
public static class SelfCheck
{
    /// <param name="allowUnpackaged">Whether a run outside a package may run as a developer build. The app never passes
    /// it, so it is <see cref="BuildFlavour.AllowsUnpackaged"/>, fixed when the build is compiled; tests pass it.</param>
    public static async Task<SelfCheckResult> RunAsync(IPackageFacts facts, IReadOnlyCollection<string> expectedFamilies, bool allowUnpackaged = BuildFlavour.AllowsUnpackaged)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(expectedFamilies);

        if (!facts.HasIdentity)
        {
            return allowUnpackaged ? SelfCheckResult.DeveloperBuild : SelfCheckResult.Unpackaged;
        }

        bool intact;
        try
        {
            intact = await facts.ContentIntactAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException or TimeoutException)
        {
            return SelfCheckResult.CouldNotCheck;
        }

        if (!intact)
        {
            return SelfCheckResult.Changed;
        }

        // A release built without our publisher identities can't tell ours from anyone's: a build problem, said as one.
        if (expectedFamilies.Count == 0)
        {
            return SelfCheckResult.NotConfigured;
        }

        // F16 (Advisor): an unexpected kind is named, so the first real signed install tells us which one Windows reports.
        if (facts.Signature is not (PackageSignature.Store or PackageSignature.Developer))
        {
            return new SelfCheckResult(SelfCheckState.NotOurs, facts.Signature) { UnexpectedSignature = true };
        }

        if (facts.FamilyName is not { Length: > 0 } family || !expectedFamilies.Contains(family, StringComparer.Ordinal))
        {
            return new SelfCheckResult(SelfCheckState.NotOurs, facts.Signature);
        }

        return new SelfCheckResult(SelfCheckState.Protected, facts.Signature);
    }
}

/// <summary>What Windows says about the running app's package. The real one is <see cref="WindowsPackageFacts"/>.</summary>
public interface IPackageFacts
{
    /// <summary>False for a run outside a package (a developer build).</summary>
    bool HasIdentity { get; }

    /// <summary>True when every file still matches the package's signed block map.</summary>
    Task<bool> ContentIntactAsync();

    PackageSignature Signature { get; }

    /// <summary>"Name_PublisherHash": the publisher is part of it, so a package re-signed by anyone else differs.</summary>
    string? FamilyName { get; }
}

/// <summary>Windows' <c>PackageSignatureKind</c>, kept here so the check can be tested without a package.</summary>
public enum PackageSignature
{
    None,
    Developer,
    Enterprise,
    Store,
    System,
}

public enum SelfCheckState
{
    /// <summary>Installed, unchanged, and published by us.</summary>
    Protected,

    /// <summary>Not installed as a package: nothing to check. Runs, and says it isn't protected.</summary>
    DeveloperBuild,

    /// <summary>A file of the app was changed or is damaged. Does not run.</summary>
    Changed,

    /// <summary>Unchanged, but not signed or not published by us. Does not run.</summary>
    NotOurs,

    /// <summary>Windows did not answer. Does not run.</summary>
    CouldNotCheck,

    /// <summary>This build lists no publisher identities to trust (a release mistake, not a change on the PC). Does not run.</summary>
    NotConfigured,

    /// <summary>F23: a Release build run outside a package (an extracted or copied exe). Can't check itself. Does not run.</summary>
    Unpackaged,
}

/// <summary>
/// F23: what this build was compiled as. Only a Debug build defines DEV_UNPACKAGED (the project file), so only a Debug
/// build may run outside a package as a developer build. A constant, not a setting: a Release build has nothing to turn on.
/// </summary>
public static class BuildFlavour
{
#if DEV_UNPACKAGED
    public const bool AllowsUnpackaged = true;
#else
    public const bool AllowsUnpackaged = false;
#endif
}

/// <summary>The outcome of the start-up check, and what the user is told.</summary>
public sealed record SelfCheckResult(SelfCheckState State, PackageSignature Signature = PackageSignature.None)
{
    public static SelfCheckResult DeveloperBuild { get; } = new(SelfCheckState.DeveloperBuild);

    public static SelfCheckResult Changed { get; } = new(SelfCheckState.Changed);

    public static SelfCheckResult NotOurs { get; } = new(SelfCheckState.NotOurs);

    public static SelfCheckResult CouldNotCheck { get; } = new(SelfCheckState.CouldNotCheck);

    public static SelfCheckResult NotConfigured { get; } = new(SelfCheckState.NotConfigured);

    public static SelfCheckResult Unpackaged { get; } = new(SelfCheckState.Unpackaged);

    /// <summary>NotOurs because Windows reports a signature kind this version does not expect (named in <see cref="Why"/>).</summary>
    public bool UnexpectedSignature { get; init; }

    /// <summary>False means the app shows <see cref="Headline"/> and ends, without reading or writing anything.</summary>
    public bool MayRun => State is SelfCheckState.Protected or SelfCheckState.DeveloperBuild;

    public string Headline => State switch
    {
        SelfCheckState.Changed => "AI Guard has been changed or damaged",
        SelfCheckState.NotOurs => "This copy of AI Guard isn't the one we published",
        SelfCheckState.CouldNotCheck => "AI Guard couldn't check its own files",
        SelfCheckState.NotConfigured => "This copy of AI Guard was built incorrectly",
        SelfCheckState.Unpackaged => "This copy of AI Guard can't check that it's genuine",
        SelfCheckState.DeveloperBuild => "Developer build: not protected",
        _ => "AI Guard's files are unchanged",
    };

    public string Why => State switch
    {
        SelfCheckState.Changed => "Some of its files no longer match what was installed. It won't scan, because results from a changed app can't be trusted.",
        SelfCheckState.NotOurs when UnexpectedSignature => $"Windows reports its signature as \"{Signature}\", which this version doesn't expect from us. It won't scan until that is checked. Please tell us you saw this.",
        SelfCheckState.NotOurs => "Its files are signed by someone else, or not signed at all. It won't scan, because results from a copy we didn't publish can't be trusted.",
        SelfCheckState.NotConfigured => "Nothing on your PC was changed. This version was released without the publisher details it uses to check its own files, so it can't confirm it is ours and won't scan. Please install the latest version.",
        SelfCheckState.CouldNotCheck => "Windows didn't answer when asked whether its files are unchanged. It won't scan until it can be sure.",
        SelfCheckState.Unpackaged => "This copy of AI Guard wasn't installed from the Microsoft Store or ravionix.com, so it can't check that it's genuine. It won't scan, and nothing on your PC was read or changed.",
        SelfCheckState.DeveloperBuild => "This copy wasn't installed from a signed package, so Windows can't check its files. Use the installed app for real protection.",
        _ => "Windows confirmed at start that every file matches the signed package.",
    };

    /// <summary>What to do: Repair or reinstall, or for a build that lists no identities, the latest version.</summary>
    public string HowToFix => State switch
    {
        SelfCheckState.NotConfigured => "Install the latest version from the Microsoft Store or our website. Repairing this copy won't help, because the problem is in how it was built.",
        SelfCheckState.Unpackaged => "Please install it from the Microsoft Store or ravionix.com.",
        _ => Repair,
    };

    public static string Repair =>
        $"Go to Settings → Apps → Installed apps → {Product.DisplayName} → Advanced options → Repair. If that doesn't help, uninstall it and install it again from the Microsoft Store or our website.";
}
