using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>
/// One place Claude Code settings came from: a file, or a registry value holding JSON. Every value
/// read from it keeps a JSON keyPath, and <see cref="At"/> turns that into a finding location.
/// </summary>
public sealed record SettingsSource(ConfigScope Scope, string Path, string? KeyPrefix = null, string? Project = null)
{
    /// <summary>True when the file only parsed with comments or trailing commas, which Claude Code rejects.</summary>
    public bool Lenient { get; init; }

    /// <summary>For plugin files: the plugin id as recorded (name@marketplace).</summary>
    public string? PluginId { get; init; }

    /// <summary>A short human label: "project settings", "managed policy (registry)".</summary>
    public string Label { get; init; } = "settings";

    /// <summary>
    /// SHA-256 of the file's bytes as the scan read them (lower-case hex), for settings files only. A
    /// fix compares it with the file on disk and refuses when the file changed after the scan.
    /// </summary>
    public string? ContentSha256 { get; init; }

    public FindingLocation At(string keyPath) => new(Path, KeyPrefix is null ? keyPath : KeyPrefix + keyPath);
}

public enum RuleList
{
    Allow = 0,
    Ask = 1,
    Deny = 2,
}

public sealed record PermissionRule(string Text, RuleList List, SettingsSource Source, string Key);

/// <summary>A value read from a settings file, with where it came from.</summary>
public sealed record Located<T>(T Value, SettingsSource Source, string Key)
{
    public FindingLocation Location => Source.At(Key);
}

/// <summary>
/// One hook handler. Commands are stored masked: a hook command can carry a token, and nothing
/// unmasked is kept past the parser.
/// </summary>
public sealed record HookHandler(
    string Event,
    string? Matcher,
    string Type,
    string? Command,
    string? Url,
    IReadOnlyList<string> HeaderNames,
    string? McpServer,
    string? McpTool,
    bool HasPrompt,
    SettingsSource Source,
    string Key);

/// <summary>A settings key whose value is a command Claude Code runs: apiKeyHelper, statusLine and the like.</summary>
public sealed record HelperCommand(string Setting, string Command, SettingsSource Source, string Key);

/// <summary>
/// An environment variable from a settings <c>env</c> block or an MCP server's <c>env</c>. The value is
/// never kept: <see cref="DisplayValue"/> is masked, and <see cref="InspectableValue"/> is set only for
/// the few non-secret names whose value is the finding (a base URL, a proxy, NODE_OPTIONS).
/// </summary>
public sealed record EnvEntry(
    string Name,
    string DisplayValue,
    bool IsVariableReference,
    bool IsEmpty,
    string? InspectableValue,
    SettingsSource Source,
    string Key);

public enum DiagnosticKind
{
    UnknownKey = 0,
    WrongType = 1,
    DuplicateKey = 2,
    Truncated = 3,
    InvisibleCharacters = 4,
    IgnoredRule = 5,
}

public sealed record ParseDiagnostic(DiagnosticKind Kind, string Key, string Detail);

/// <summary>Everything the parser took from one settings source.</summary>
public sealed class ClaudeSettingsDocument(SettingsSource source)
{
    public SettingsSource Source { get; } = source;

    public List<PermissionRule> Rules { get; } = [];

    public Located<string>? DefaultMode { get; set; }

    public List<Located<string>> AdditionalDirectories { get; } = [];

    public Located<string>? DisableBypassPermissionsMode { get; set; }

    public Located<string>? DisableAutoMode { get; set; }

    public Located<bool>? SkipDangerousModePermissionPrompt { get; set; }

    public Located<bool>? DisableAllHooks { get; set; }

    public Located<bool>? AllowManagedHooksOnly { get; set; }

    public Located<bool>? AllowManagedPermissionRulesOnly { get; set; }

    public Located<bool>? AllowManagedMcpServersOnly { get; set; }

    public Located<bool>? EnableAllProjectMcpServers { get; set; }

    public List<Located<string>> EnabledMcpjsonServers { get; } = [];

    public List<Located<string>> DisabledMcpjsonServers { get; } = [];

    public List<HookHandler> Hooks { get; } = [];

    public List<HelperCommand> HelperCommands { get; } = [];

    public List<EnvEntry> Env { get; } = [];

    public List<Located<string>> EnabledPlugins { get; } = [];

    /// <summary>Plugins explicitly set to false in enabledPlugins.</summary>
    public List<Located<string>> DisabledPlugins { get; } = [];

    public List<Located<string>> ExtraKnownMarketplaces { get; } = [];

    public Located<bool>? SandboxEnabled { get; set; }

    /// <summary>disableSkillShellExecution (https://code.claude.com/docs/en/settings-reference, scope "Any file").</summary>
    public Located<bool>? DisableSkillShellExecution { get; set; }

    public List<ParseDiagnostic> Diagnostics { get; } = [];

    /// <summary>F27d: sets a key other than the two control keys, so as a managed source it counts (first-wins).</summary>
    public bool HasPolicyKey { get; set; }

    /// <summary>F27d: "first-wins" (the default) or "merge"; read from the highest managed source that has it.</summary>
    public Located<string>? ManagedSourcesBehavior { get; set; }
}
