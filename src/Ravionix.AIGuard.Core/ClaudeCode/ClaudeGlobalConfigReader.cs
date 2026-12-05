using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>Per-project state Claude Code keeps in ~/.claude.json, limited to the allow-listed keys.</summary>
public sealed class ClaudeProjectState(string path, string keyPath, string configPath)
{
    /// <summary>The project path exactly as written in ~/.claude.json (sanitised).</summary>
    public string Path { get; } = path;

    public string Key { get; } = keyPath;

    /// <summary>The ~/.claude.json file this entry came from.</summary>
    public string ConfigPath { get; } = configPath;

    public List<McpServer> LocalServers { get; } = [];

    /// <summary>
    /// Whether the user accepted the trust dialog. The key name (hasTrustDialogAccepted) is not
    /// documented, so this is a best-effort hint and findings built on it are labelled inferred.
    /// </summary>
    public bool? TrustAccepted { get; set; }

    public List<string> EnabledMcpServers { get; } = [];

    public List<string> DisabledMcpServers { get; } = [];

    public List<string> EnabledMcpjsonServers { get; } = [];

    public List<string> DisabledMcpjsonServers { get; } = [];

    public bool? EnableAllProjectMcpServers { get; set; }

    /// <summary>Tools the user chose to always allow for this project (undocumented key; inferred).</summary>
    public List<string> AllowedTools { get; } = [];
}

/// <summary>What was read from ~/.claude.json.</summary>
public sealed class ClaudeGlobalConfig(string path)
{
    public string Path { get; } = path;

    public ReadStatus ReadStatus { get; set; } = ReadStatus.NotFound;

    public ExtractStatus? ExtractStatus { get; set; }

    public string? Error { get; set; }

    public List<McpServer> UserServers { get; } = [];

    public Dictionary<string, ClaudeProjectState> Projects { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<ParseDiagnostic> Diagnostics { get; } = [];

    /// <summary>Allow-listed values too large to read; reported, never silently dropped.</summary>
    public List<string> OversizedPointers { get; } = [];

    /// <summary>The allow-listed values as read, for the secrets sweep. Nothing outside the allow-list is here.</summary>
    public List<ExtractedValue> SecretValues { get; } = [];

    public bool Exists => ReadStatus != ReadStatus.NotFound;
}

/// <summary>
/// Reads ~/.claude.json through a key allow-list.
/// <para>
/// The file mixes MCP configuration with per-project state, and older Claude Code versions kept
/// prompt history under projects.&lt;path&gt;.history. Only the keys below are read. Everything else is
/// skipped by <see cref="StreamingJsonExtractor"/> without being turned into strings, so prompt
/// history is never materialised and memory stays bounded however large the file is.
/// Documented keys: https://code.claude.com/docs/en/mcp, /claude-directory (checked 2026-10-08).
/// </para>
/// </summary>
public static class ClaudeGlobalConfigReader
{
    /// <summary>The per-project keys read. Anything else under a project is skipped unread.</summary>
    public static readonly IReadOnlySet<string> ProjectKeys = new HashSet<string>(StringComparer.Ordinal)
    {
        "mcpServers", "enabledMcpServers", "disabledMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers",
        "enableAllProjectMcpServers", "hasTrustDialogAccepted", "allowedTools",
    };

    public static ClaudeGlobalConfig Read(string path, SafeFileReader reader, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reader);

        var config = new ClaudeGlobalConfig(path);
        var limits = reader.Limits;

        using var stream = reader.OpenStream(path, limits.MaxGlobalConfigBytes, out var open);
        config.ReadStatus = open.Status;
        if (stream is null)
        {
            config.Error = open.Detail;
            return config;
        }

        var extract = StreamingJsonExtractor.Extract(
            stream,
            Interest,
            maxInterestDepth: 3,
            maxDepth: limits.MaxJsonDepth,
            maxTokenBytes: limits.MaxJsonTokenBytes,
            maxCaptureBytes: limits.MaxExtractedValueBytes,
            cancellationToken);

        config.ExtractStatus = extract.Status;
        config.Error = extract.Error;
        config.OversizedPointers.AddRange(extract.OversizedValues.Select(p => JsonPointer.Of([.. p])));

        var source = new SettingsSource(ConfigScope.User, path) { Label = "Claude Code global config (~/.claude.json)" };

        // Every recorded project, including ones with none of the allow-listed keys.
        foreach (var descended in extract.Descended.Where(p => p.Count == 2 && p[0] == "projects"))
        {
            config.Projects.TryAdd(descended[1], new ClaudeProjectState(DisplayText.Sanitize(descended[1], 1024), JsonPointer.Of("projects", descended[1]), path));
        }

        config.SecretValues.AddRange(extract.Values);

        foreach (var value in extract.Values)
        {
            var keyPath = JsonPointer.Of([.. value.Path]);
            using var parsed = JsonInput.ParseObjectOrValue(value.Utf8, limits.MaxJsonDepth);
            if (parsed is null)
            {
                config.Diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "This value could not be read."));
                continue;
            }

            var element = parsed.RootElement;

            if (value.Path.Count == 1)
            {
                config.UserServers.AddRange(McpServerParser.Parse(element, McpOrigin.User, source, keyPath, limits.MaxListItems, config.Diagnostics));
                continue;
            }

            var projectPath = value.Path[1];
            if (!config.Projects.TryGetValue(projectPath, out var project))
            {
                project = new ClaudeProjectState(DisplayText.Sanitize(projectPath, 1024), JsonPointer.Of("projects", projectPath), path);
                config.Projects[projectPath] = project;
            }

            var projectSource = source with { Scope = ConfigScope.Local, Project = projectPath, Label = "Claude Code local tool server config (~/.claude.json)" };

            switch (value.Path[2])
            {
                case "mcpServers":
                    project.LocalServers.AddRange(McpServerParser.Parse(element, McpOrigin.Local, projectSource, keyPath, limits.MaxListItems, config.Diagnostics));
                    break;
                case "hasTrustDialogAccepted":
                    project.TrustAccepted = element.ValueKind switch
                    {
                        JsonValueKind.True => true,
                        JsonValueKind.False => false,
                        _ => null,
                    };
                    break;
                case "enableAllProjectMcpServers":
                    project.EnableAllProjectMcpServers = element.ValueKind == JsonValueKind.True ? true : element.ValueKind == JsonValueKind.False ? false : null;
                    break;
                case "enabledMcpServers":
                    project.EnabledMcpServers.AddRange(Strings(element, limits.MaxListItems));
                    break;
                case "disabledMcpServers":
                    project.DisabledMcpServers.AddRange(Strings(element, limits.MaxListItems));
                    break;
                case "enabledMcpjsonServers":
                    project.EnabledMcpjsonServers.AddRange(Strings(element, limits.MaxListItems));
                    break;
                case "disabledMcpjsonServers":
                    project.DisabledMcpjsonServers.AddRange(Strings(element, limits.MaxListItems));
                    break;
                case "allowedTools":
                    project.AllowedTools.AddRange(Strings(element, limits.MaxListItems));
                    break;
            }
        }

        return config;
    }

    private static PathInterest Interest(IReadOnlyList<string> path) => path.Count switch
    {
        1 => path[0] switch
        {
            "mcpServers" => PathInterest.Capture,
            "projects" => PathInterest.Descend,
            _ => PathInterest.Skip,
        },
        2 => path[0] == "projects" ? PathInterest.Descend : PathInterest.Skip,
        3 => path[0] == "projects" && ProjectKeys.Contains(path[2]) ? PathInterest.Capture : PathInterest.Skip,
        _ => PathInterest.Skip,
    };

    private static IEnumerable<string> Strings(JsonElement element, int max) =>
        element.ValueKind == JsonValueKind.Array
            ? element.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Take(max).Select(e => DisplayText.Sanitize(e.GetString(), 256))
            : [];
}
