using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>A config file (or registry value) that could not be read cleanly. Becomes a finding.</summary>
public sealed record SourceProblem(
    string Path,
    ConfigScope Scope,
    ReadStatus? ReadStatus,
    JsonParseStatus? ParseStatus,
    string Detail,
    string? Project);

/// <summary>Whether the user trusted a project folder in Claude Code.</summary>
public enum TrustState
{
    /// <summary>No record found. Project rules and servers apply the moment the folder is trusted.</summary>
    Unknown = 0,

    Trusted = 1,
    NotTrusted = 2,
}

/// <summary>What the scanner read for one project folder.</summary>
public sealed class ClaudeProjectModel(string root)
{
    public string Root { get; } = root;

    public ClaudeSettingsDocument? Shared { get; set; }

    public ClaudeSettingsDocument? Local { get; set; }

    /// <summary>Servers from the project's .mcp.json.</summary>
    public List<McpServer> McpFileServers { get; } = [];

    /// <summary>Servers from ~/.claude.json projects.&lt;root&gt;.mcpServers.</summary>
    public List<McpServer> LocalServers { get; } = [];

    /// <summary>Per-project state from ~/.claude.json, when an entry matched this folder.</summary>
    public ClaudeProjectState? GlobalState { get; set; }

    /// <summary>Inferred from ~/.claude.json (undocumented key).</summary>
    public TrustState Trust { get; set; }

    /// <summary>The project is the home folder, whose .claude folder is the user folder.</summary>
    public bool IsUserHome { get; set; }

    public IEnumerable<ClaudeSettingsDocument> Documents => new[] { Local, Shared }.Where(d => d is not null)!;
}

public enum CredentialsState
{
    Absent = 0,
    Present = 1,

    /// <summary>Present and readable by Everyone, Users or Authenticated Users.</summary>
    BroadlyReadable = 2,

    /// <summary>Present but its permissions could not be read.</summary>
    PermissionsUnknown = 3,
}

/// <summary>Everything read for Claude Code, before any judgement. The rules turn this into findings.</summary>
public sealed class ClaudeScanModel
{
    public required ScanEnvironment Environment { get; init; }

    public required ClaudeInstallation Installation { get; init; }

    /// <summary>Admin-controlled managed sources in merge order: HKLM registry, managed-settings.json, managed-settings.d/*.json.</summary>
    public List<ClaudeSettingsDocument> Managed { get; } = [];

    /// <summary>F27d: the HKLM policy value, also first in <see cref="Managed"/>. It outranks the managed files.</summary>
    public ClaudeSettingsDocument? MachinePolicy { get; set; }

    /// <summary>The HKCU policy value. Applied only when no admin source exists.</summary>
    public ClaudeSettingsDocument? UserPolicy { get; set; }

    public bool UserPolicyApplied => UserPolicy is not null && Managed.Count == 0;

    /// <summary>The legacy ProgramData managed file, which current Claude Code does not read.</summary>
    public ClaudeSettingsDocument? LegacyManaged { get; set; }

    public ClaudeSettingsDocument? User { get; set; }

    public List<McpServer> ManagedServers { get; } = [];

    public List<McpServer> UserServers { get; } = [];

    public List<McpServer> PluginServers { get; } = [];

    public List<HookHandler> PluginHooks { get; } = [];

    public List<ClaudeProjectModel> Projects { get; } = [];

    public List<ClaudeGlobalConfig> GlobalConfigs { get; } = [];

    public List<InventoryItem> Inventory { get; } = [];

    public List<SourceProblem> Problems { get; } = [];

    /// <summary>Diagnostics from parsers that are not tied to a settings document (MCP files, global config).</summary>
    public List<(string Path, ParseDiagnostic Diagnostic, ConfigScope Scope, string? Project)> OtherDiagnostics { get; } = [];

    /// <summary>Secrets found in the config files read (masked and fingerprinted only).</summary>
    public List<LocatedSecret> Secrets { get; } = [];

    public CredentialsState Credentials { get; set; }

    public string CredentialsPath { get; set; } = string.Empty;

    /// <summary>
    /// All settings documents read for the user (not project-specific), strongest first, including managed ones Claude
    /// Code passes over. Rules that raise concern read this; see <see cref="AppliedChain"/> for anything that reassures.
    /// </summary>
    public IEnumerable<ClaudeSettingsDocument> UserChain =>
        Managed.Concat(UserPolicyApplied ? [UserPolicy!] : []).Concat(User is null ? [] : [User]);

    /// <summary>F27f: the admin managed documents Claude Code applies (<see cref="ModeLock.Sources"/>).</summary>
    public IReadOnlyList<ClaudeSettingsDocument> AppliedManaged => ModeLock.Sources(this).Applied;

    /// <summary>
    /// F27f (Advisor): <see cref="UserChain"/> without the managed documents Claude Code passes over. Anything that lowers
    /// a level or counts as protection (the default mode, deny rules, a plugin or tool server switched off) reads this,
    /// so a policy that doesn't apply never reassures.
    /// </summary>
    public IEnumerable<ClaudeSettingsDocument> AppliedChain =>
        AppliedManaged.Concat(UserPolicyApplied ? [UserPolicy!] : []).Concat(User is null ? [] : [User]);

    /// <summary>F27f: a managed document Claude Code passes over, because a higher-ranked source has a policy key.</summary>
    public bool IsSkipped(ClaudeSettingsDocument doc) => Managed.Contains(doc) && !AppliedManaged.Contains(doc);

    /// <summary>
    /// Whether a plugin is turned on, from enabledPlugins in the strongest settings that mention it.
    /// Null when no settings mention it; callers then assume it is on (fail-safe).
    /// </summary>
    public static bool? PluginEnabled(string pluginId, IEnumerable<ClaudeSettingsDocument> chain)
    {
        foreach (var doc in chain)
        {
            if (doc.EnabledPlugins.Any(p => string.Equals(p.Value, pluginId, StringComparison.Ordinal)))
            {
                return true;
            }

            if (doc.DisabledPlugins.Any(p => string.Equals(p.Value, pluginId, StringComparison.Ordinal)))
            {
                return false;
            }
        }

        return null;
    }

    /// <summary>True when the hook or server comes from a plugin that settings turn off.</summary>
    public static bool IsFromDisabledPlugin(SettingsSource source, IEnumerable<ClaudeSettingsDocument> chain) =>
        source.PluginId is { } id && PluginEnabled(id, chain) == false;

    public IEnumerable<ClaudeSettingsDocument> AllDocuments =>
        UserChain.Concat(Projects.SelectMany(p => p.Documents));
}
