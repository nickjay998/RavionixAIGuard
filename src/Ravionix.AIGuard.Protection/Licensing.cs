namespace Ravionix.AIGuard.Protection;

/// <summary>F23: the tiers. Free is everyone during the beta; the paid tiers are decided later (design note section 49).</summary>
public enum LicenseTier
{
    Free,
    Pro,
}

/// <summary>Where a licence comes from: none (Free), the Microsoft Store, or a signed licence file.</summary>
public enum LicenseSource
{
    None,
    Store,
    SignedFile,
}

/// <summary>The features a tier can gate. Each is checked where it is used, not through one switch.</summary>
public enum Feature
{
    WatchStart,
    Export,
    FixAll,
    RobotDesktopAlerts,
}

/// <summary>The licence now: its tier, where it came from, and the holder's name for a signed licence file.</summary>
public sealed record LicenseInfo(LicenseTier Tier, LicenseSource Source, string? Holder);

/// <summary>
/// F23 (Advisor, owner-approved 2026-10-28): the licence seam. Every gate asks <see cref="Allows"/> at the moment it is
/// used. An implementation re-validates on each call cheaply: the Store's licence state, or the licence file's signature
/// and expiry. Never a flag cached at start, so patching one place doesn't unlock the others.
/// </summary>
public interface ILicenseState
{
    LicenseInfo Current();

    bool Allows(Feature feature);
}

/// <summary>
/// F23: the beta. Everyone is Free, and Free has every current feature, so nothing changes for anyone. The Store and
/// signed-file implementations come later, once the tiers are decided (design note section 49).
/// </summary>
public sealed class BetaLicenseState : ILicenseState
{
    /// <summary>What Free includes during the beta: everything AI Guard does today.</summary>
    public static IReadOnlySet<Feature> FreeDuringBeta { get; } = new HashSet<Feature>(Enum.GetValues<Feature>());

    public LicenseInfo Current() => new(LicenseTier.Free, LicenseSource.None, null);

    public bool Allows(Feature feature) => Current().Tier == LicenseTier.Pro || FreeDuringBeta.Contains(feature);
}
