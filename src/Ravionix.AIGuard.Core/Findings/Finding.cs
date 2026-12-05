namespace Ravionix.AIGuard.Core.Findings;

/// <summary>How much a finding matters. Ordered so a higher value is worse.</summary>
public enum Severity
{
    Ok = 0,
    Info = 1,
    Medium = 2,
    High = 3,
}

/// <summary>How sure the scanner is that the finding describes what the agent will actually do.</summary>
public enum Confidence
{
    /// <summary>Read directly from a documented setting.</summary>
    Certain = 0,

    /// <summary>True for some agent versions only, and the version decided it (or could not be read).</summary>
    VersionDependent = 1,

    /// <summary>Based on an undocumented file or key. Stated so nobody mistakes it for fact.</summary>
    Inferred = 2,
}

public enum AgentKind
{
    ClaudeCode = 0,
    ClaudeDesktop = 1,
    Cursor = 2,
    VsCodeCopilot = 3,
    CopilotCli = 4,
    Codex = 5,
    GeminiCli = 6,
    Windsurf = 7,
    Cline = 8,
    RooCode = 9,
    Continue = 10,

    /// <summary>OpenClaw, the multi-channel AI gateway (F8 step 3).</summary>
    OpenClaw = 11,

    LmStudio = 12,

    /// <summary>JetBrains IDEs with AI Assistant or Junie.</summary>
    JetBrains = 13,

    /// <summary>A finding about several agents at once (the same MCP server planted in many configs).</summary>
    CrossAgent = 100,

    /// <summary>Plain files every agent can read: .env files, shell profiles, package-manager configs.</summary>
    Workstation = 101,

    /// <summary>F12: the Windows account agents run under (admin rights, UAC, folders open to every account).</summary>
    WindowsAccount = 102,
}

/// <summary>What kind of control would stop the risk a finding describes.</summary>
public enum GuardKind
{
    /// <summary>A permission deny or ask rule the agent understands.</summary>
    DenyRule = 0,

    /// <summary>An administrator (managed) setting that locks the behaviour off.</summary>
    ManagedSetting = 1,

    /// <summary>A setting the user can change in the agent's own config.</summary>
    AgentSetting = 2,

    /// <summary>Removing the entry is the only fix.</summary>
    RemoveEntry = 3,

    /// <summary>Pinning a package to an exact version.</summary>
    PinVersion = 4,
}

/// <summary>
/// The rule that would block a finding's risk, stated as data so a later "Guard Rules" profile can
/// offer it for the user to apply with a click. The scanner itself never applies it (promise 3).
/// </summary>
public sealed record GuardHint(GuardKind Kind, string Rule, string? Where = null);

/// <summary>Which settings layer a value came from. Managed is the strongest, Plugin the weakest.</summary>
public enum ConfigScope
{
    Managed = 0,
    User = 1,
    Project = 2,
    Local = 3,
    Plugin = 4,
    Machine = 5,
}

/// <summary>
/// Where a finding was found (promise 5). <see cref="Key"/> is an RFC 6901 JSON pointer into the
/// file, or the registry value name followed by a pointer into its JSON.
/// </summary>
public sealed record FindingLocation(string Path, string? Key = null)
{
    public override string ToString() => Key is null ? Path : $"{Path} @ {Key}";
}

/// <summary>
/// One thing the user should know about. Every finding says where, why and what to do: a finding
/// without those is noise to a non-specialist. Text that came from a scanned file is sanitised and
/// masked before it reaches here; nothing in a finding is ever a full secret.
/// </summary>
public sealed record Finding
{
    public required string RuleId { get; init; }

    public required AgentKind Agent { get; init; }

    public required Severity Severity { get; init; }

    public required string Title { get; init; }

    public required FindingLocation Location { get; init; }

    /// <summary>Masked, sanitised, length-capped excerpt (a command line, a rule). Never a secret.</summary>
    public string? Evidence { get; init; }

    public required string Why { get; init; }

    /// <summary>
    /// Technical background for the details pane and the reports only (F7.1): event names, attack history. The
    /// fix preview and the titles keep to <see cref="Why"/>, in plain words.
    /// </summary>
    public string? Background { get; init; }

    public required string Fix { get; init; }

    public Confidence Confidence { get; init; } = Confidence.Certain;

    public ConfigScope? Scope { get; init; }

    /// <summary>The project folder the finding applies to, when it is project-specific.</summary>
    public string? Project { get; init; }

    /// <summary>Other places the same thing was found, for grouped findings.</summary>
    public IReadOnlyList<FindingLocation> RelatedLocations { get; init; } = [];

    /// <summary>The rule that would block this, when one exists.</summary>
    public GuardHint? Guard { get; init; }

    /// <summary>
    /// What the finding is about, when several scanners can report the same thing. The risk engine
    /// merges findings that share a subject. It is a hash (see <see cref="SubjectFor"/>), never the raw
    /// identity, because identities such as an MCP command line can carry a secret.
    /// </summary>
    public string? Subject { get; init; }

    /// <summary>A subject key: the kind, then the first 16 bytes of SHA-256 of the identity, in hex.</summary>
    public static string SubjectFor(string kind, string identity) =>
        kind + ":" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(identity)).AsSpan(0, 16));
}
