using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>What the mode lock looks like on this PC, as far as AI Guard can see.</summary>
public enum ModeLockState
{
    /// <summary>Neither mode is blocked by an administrator's policy.</summary>
    NotSet,

    /// <summary>One of the two modes is blocked, the other isn't.</summary>
    Partial,

    /// <summary>Both bypass and auto mode are blocked by the policy Claude Code uses.</summary>
    On,

    /// <summary>A lock is written in a managed source that Claude Code passes over, so it does nothing.</summary>
    Skipped,
}

/// <summary>The mode lock's evaluation; see <see cref="ModeLock.Evaluate"/>.</summary>
/// <param name="BypassLocked">permissions.disableBypassPermissionsMode is "disable" in the policy Claude Code uses.</param>
/// <param name="AutoLocked">disableAutoMode is "disable" in the policy Claude Code uses.</param>
/// <param name="RegistryWins">The HKLM policy has a policy key, so Claude Code uses it and passes over the files.</param>
/// <param name="OtherPolicy">A managed source other than AI Guard's suggested file exists (perhaps an employer's).</param>
/// <param name="OwnFileFound">AI Guard's suggested file is there (read or not).</param>
/// <param name="Unreadable">Managed sources Claude Code can't read; one it can't parse stops it starting.</param>
/// <param name="Where">The document that holds the lock in force, for the finding's location.</param>
public sealed record ModeLockStatus(
    ModeLockState State,
    bool BypassLocked,
    bool AutoLocked,
    bool RegistryWins,
    bool OtherPolicy,
    bool OwnFileFound,
    IReadOnlyList<string> Unreadable,
    SettingsSource? Where);

/// <summary>
/// F27d (Advisor, owner-approved 2026-10-29; design note section 51): the guided managed lock. AI Guard never writes
/// it, elevates or starts a process. It shows the exact JSON and the steps to save it as an administrator in a drop-in
/// file under C:\Program Files\ClaudeCode\managed-settings.d (so an existing managed-settings.json is never touched),
/// then checks, read-only, whether the lock is in force.
/// <para>
/// Claude Code ranks its managed sources and, by default ("first-wins"), uses only the highest one that has a policy
/// key: server-managed settings, then the HKLM policy, then managed-settings.json and the drop-ins merged in order,
/// where a later file's single value replaces an earlier one. With managedSourcesBehavior "merge" in the highest
/// source, a lock in any admin source applies. Server-managed settings can't be seen from here, so a lock delivered
/// that way reads as not set (code.claude.com/docs/en/managed-settings, checked 2026-10-29).
/// </para>
/// </summary>
public static class ModeLock
{
    /// <summary>The drop-in file's name. The lowercase word matches the helper's (aiguard-hook.exe).</summary>
    public const string FileName = "aiguard-mode-lock.json";

    /// <summary>The exact file content AI Guard suggests: both switches, nothing else.</summary>
    public const string Json = "{\n  \"disableAutoMode\": \"disable\",\n  \"permissions\": {\n    \"disableBypassPermissionsMode\": \"disable\"\n  }\n}\n";

    /// <summary>The two settings, as lines to add to someone else's policy.</summary>
    public const string Lines = "\"disableAutoMode\": \"disable\"\n\"permissions\": { \"disableBypassPermissionsMode\": \"disable\" }";

    public static string Folder(string programFiles) => Path.Combine(programFiles, "ClaudeCode", "managed-settings.d");

    public static string FilePath(string programFiles) => Path.Combine(Folder(programFiles), FileName);

    public static ModeLockStatus Evaluate(ClaudeScanModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var own = FilePath(model.Environment.ProgramFiles);
        var registry = model.MachinePolicy;
        var files = model.Managed.Where(d => !ReferenceEquals(d, registry)).ToList();
        var unreadable = model.Problems.Where(p => p.Scope == ConfigScope.Managed).Select(p => p.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var ownFound = files.Any(d => IsOwn(d, own)) || unreadable.Any(p => string.Equals(p, own, StringComparison.OrdinalIgnoreCase));
        var other = registry is not null || files.Any(d => !IsOwn(d, own))
            || unreadable.Any(p => !string.Equals(p, own, StringComparison.OrdinalIgnoreCase));

        var registryWins = registry?.HasPolicyKey == true;
        var bypass = InForce(model, d => d.DisableBypassPermissionsMode, v => v == "disable");
        var auto = InForce(model, d => d.DisableAutoMode, v => v == "disable");
        var bypassOn = IsDisable(bypass);
        var autoOn = IsDisable(auto);
        var state = (bypassOn, autoOn) switch
        {
            (true, true) => ModeLockState.On,
            (true, false) or (false, true) => ModeLockState.Partial,
            _ when model.Managed.Any(d => IsDisable(d.DisableBypassPermissionsMode) || IsDisable(d.DisableAutoMode)) => ModeLockState.Skipped,
            _ => ModeLockState.NotSet,
        };

        return new ModeLockStatus(state, bypassOn, autoOn, registryWins, other, ownFound, unreadable, (bypassOn ? bypass : autoOn ? auto : null)?.Source);
    }

    /// <summary>
    /// F27e: the admin managed documents Claude Code applies, strongest last within the files: under "first-wins" the
    /// HKLM policy alone when it has a policy key, otherwise the files; under "merge" every admin source.
    /// </summary>
    public static (IReadOnlyList<ClaudeSettingsDocument> Applied, bool Merge) Sources(ClaudeScanModel model)
    {
        ArgumentNullException.ThrowIfNull(model);
        var registry = model.MachinePolicy;
        var files = model.Managed.Where(d => !ReferenceEquals(d, registry)).ToList();
        var registryWins = registry?.HasPolicyKey == true;
        var highest = registryWins || registry?.ManagedSourcesBehavior is not null
            ? registry!.ManagedSourcesBehavior
            : files.LastOrDefault(d => d.ManagedSourcesBehavior is not null)?.ManagedSourcesBehavior;
        var merge = string.Equals(highest?.Value, "merge", StringComparison.Ordinal);
        return (merge ? model.Managed : registryWins ? [registry!] : files, merge);
    }

    /// <summary>
    /// F27e: the value of a lock-like key in the admin policy Claude Code applies. Under "merge" the strictest value any
    /// admin source sets; under "first-wins" the last one set in the applied source (a later drop-in replaces it).
    /// </summary>
    public static Located<T>? InForce<T>(ClaudeScanModel model, Func<ClaudeSettingsDocument, Located<T>?> pick, Func<T, bool> strict)
    {
        ArgumentNullException.ThrowIfNull(pick);
        ArgumentNullException.ThrowIfNull(strict);
        var (applied, merge) = Sources(model);
        return merge
            ? applied.Select(pick).FirstOrDefault(v => v is not null && strict(v.Value))
            : applied.Select(pick).LastOrDefault(v => v is not null);
    }

    private static bool IsOwn(ClaudeSettingsDocument doc, string own) => string.Equals(doc.Source.Path, own, StringComparison.OrdinalIgnoreCase);

    private static bool IsDisable(Located<string>? value) => string.Equals(value?.Value, "disable", StringComparison.Ordinal);
}
