using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Formats;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>Everything an agent scanner may use. All file access goes through <see cref="Reader"/>.</summary>
public sealed record AgentScanContext(
    ScanEnvironment Environment,
    SafeFileReader Reader,
    IPolicyRegistry Registry,
    IReadOnlyList<string> Projects,
    IReadOnlyList<RunningProcess> Processes,
    SecretDetector Secrets);

/// <summary>Whether an agent's path or key is stated in the vendor's docs or only inferred.</summary>
public enum PathConfidence
{
    Documented = 0,
    Inferred = 1,
}

/// <summary>One piece of evidence that an agent is present: a config file, an install folder, an extension.</summary>
public sealed record AgentEvidence(string What, string Path, PathConfidence Confidence);

/// <summary>What the scan found for one agent.</summary>
public sealed record AgentReport
{
    public required AgentKind Agent { get; init; }

    public required string Name { get; init; }

    public bool Detected => Evidence.Count > 0 || Running.Count > 0;

    public IReadOnlyList<AgentEvidence> Evidence { get; init; } = [];

    public string? Version { get; init; }

    /// <summary>Processes that look like this agent, from a read-only snapshot. Names are inferred, not documented.</summary>
    public IReadOnlyList<RunningProcess> Running { get; init; } = [];

    public IReadOnlyList<McpServer> Servers { get; init; } = [];

    public IReadOnlyList<Finding> Findings { get; init; } = [];

    /// <summary>Secrets in this agent's config files. Turned into findings once, across all agents.</summary>
    public IReadOnlyList<LocatedSecret> Secrets { get; init; } = [];

    /// <summary>One plain line on whether the agent asks before acting, when the config says.</summary>
    public string? ApprovalSummary { get; init; }

    /// <summary>
    /// The approval settings that apply outside any one project, by key (Codex: approval_policy and
    /// sandbox_mode), for the agent's permission level. Values are setting words, sanitised; never secrets.
    /// </summary>
    public IReadOnlyDictionary<string, string> Settings { get; init; } = new Dictionary<string, string>(StringComparer.Ordinal);
}

/// <summary>Reads one agent's configuration. Implementations never write, run or connect.</summary>
public interface IAgentScanner
{
    AgentKind Agent { get; }

    AgentReport Scan(AgentScanContext context);
}

/// <summary>A config file read and parsed, or the finding that explains why it could not be.</summary>
public sealed class LoadedConfig : IDisposable
{
    internal LoadedConfig(string path, JsonDocument? document, bool lenient)
    {
        Path = path;
        Document = document;
        Lenient = lenient;
    }

    public string Path { get; }

    public JsonDocument? Document { get; }

    /// <summary>Parsed only with comments or trailing commas allowed. Normal for VS Code-style JSONC files.</summary>
    public bool Lenient { get; }

    public JsonElement Root => Document!.RootElement;

    public void Dispose() => Document?.Dispose();
}

public enum ConfigFormat
{
    /// <summary>Strict JSON; comments or trailing commas are reported, because the agent rejects them.</summary>
    Json = 0,

    /// <summary>JSON with comments (VS Code, Cursor settings): comments and trailing commas are normal.</summary>
    Jsonc = 1,

    Toml = 2,
    Yaml = 3,
}

/// <summary>Shared helpers for agent scanners: loading configs safely and turning read problems into findings.</summary>
public sealed class AgentHelper(AgentScanContext context, AgentKind agent, string prefix, string agentName)
{
    public AgentScanContext Context { get; } = context;

    public AgentKind Agent { get; } = agent;

    public string Prefix { get; } = prefix;

    public string AgentName { get; } = agentName;

    public List<Finding> Findings { get; } = [];

    public List<AgentEvidence> Evidence { get; } = [];

    public List<McpServer> Servers { get; } = [];

    public List<LocatedSecret> Secrets { get; } = [];

    /// <summary>See <see cref="AgentReport.Settings"/>. The first value recorded for a key wins.</summary>
    public Dictionary<string, string> Settings { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Loads a config file. Missing returns null quietly; anything else that stops it being read
    /// becomes a Medium finding, because an unreadable config cannot be vouched for.
    /// </summary>
    public LoadedConfig? Load(string path, ConfigFormat format, ConfigScope scope, string? project = null, PathConfidence confidence = PathConfidence.Documented, string? what = null)
    {
        var limits = Context.Reader.Limits;
        var read = Context.Reader.ReadAll(path, limits.MaxConfigBytes);

        if (read.Status == ReadStatus.NotFound)
        {
            return null;
        }

        Evidence.Add(new AgentEvidence(what ?? System.IO.Path.GetFileName(read.Path), read.Path, confidence));

        if (!read.IsOk)
        {
            Unreadable(read.Path, read.Detail ?? "The file could not be read.", scope, project, read.Status == ReadStatus.ReparsePoint ? "FILE-LINK" : read.Status == ReadStatus.TooLarge ? "FILE-OVERSIZED" : "FILE-UNREADABLE");
            return null;
        }

        try
        {
            switch (format)
            {
                case ConfigFormat.Json or ConfigFormat.Jsonc:
                    {
                        var parsed = JsonInput.ParseObject(read.Content, limits.MaxJsonDepth);
                        if (!parsed.IsUsable)
                        {
                            parsed.Dispose();
                            Unreadable(read.Path, parsed.Error ?? "Not valid JSON.", scope, project, parsed.Status == JsonParseStatus.TooDeep ? "FILE-OVERSIZED" : "FILE-UNREADABLE");
                            return null;
                        }

                        if (parsed.Status == JsonParseStatus.Lenient && format == ConfigFormat.Json)
                        {
                            Add("FILE-SYNTAX", Severity.Medium, "A settings file has mistakes the app may reject", new FindingLocation(read.Path),
                                "The file uses comments or trailing commas, which strict JSON readers reject. Its contents were still checked.",
                                "Remove the comments and trailing commas.", scope: scope, project: project);
                        }

                        Secrets.AddRange(SecretSweep.Json(Context.Secrets, parsed.Document!.RootElement, read.Path, null, string.Empty, Agent, scope, project));
                        return new LoadedConfig(read.Path, parsed.Document, parsed.Status == JsonParseStatus.Lenient);
                    }

                case ConfigFormat.Toml or ConfigFormat.Yaml:
                    {
                        if (!System.Text.Unicode.Utf8.IsValid(read.Content.Span))
                        {
                            Unreadable(read.Path, "Not valid UTF-8 text.", scope, project, "FILE-UNREADABLE");
                            return null;
                        }

                        var text = Encoding.UTF8.GetString(read.Content.Span);
                        JsonNode? node = format == ConfigFormat.Toml ? TomlReader.Parse(text, limits.MaxJsonDepth / 2) : YamlReader.Parse(text, limits.MaxJsonDepth / 2);
                        var json = (node ?? new JsonObject()).ToJsonString();
                        var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = limits.MaxJsonDepth });
                        if (!JsonInput.HasReadableText(document, Encoding.UTF8.GetBytes(json)))
                        {
                            document.Dispose();
                            Unreadable(read.Path, JsonInput.InvalidTextError, scope, project, "FILE-UNREADABLE");
                            return null;
                        }

                        if (document.RootElement.ValueKind != JsonValueKind.Object)
                        {
                            document.Dispose();
                            Unreadable(read.Path, "The file does not hold a settings map.", scope, project, "FILE-UNREADABLE");
                            return null;
                        }

                        Secrets.AddRange(SecretSweep.Json(Context.Secrets, document.RootElement, read.Path, null, string.Empty, Agent, scope, project));
                        return new LoadedConfig(read.Path, document, false);
                    }
            }
        }
        catch (ConfigFormatException ex)
        {
            // Fixed text plus a line number, built by our own reader; never content from the file.
            Unreadable(read.Path, ex.Message, scope, project, "FILE-UNREADABLE");
        }
        catch (JsonException)
        {
            Unreadable(read.Path, "The file could not be converted for checking.", scope, project, "FILE-UNREADABLE");
        }

        return null;
    }

    public static SettingsSource Source(LoadedConfig config, ConfigScope scope, string label, string? project = null) =>
        new(scope, config.Path, Project: project) { Label = label };

    public void Unreadable(string path, string detail, ConfigScope scope, string? project, string id) =>
        Add(id, Severity.Medium, id switch
        {
            "FILE-LINK" => "A settings file is a link, so it was not checked",
            "FILE-OVERSIZED" => "A settings file is too big to check",
            _ => "A settings file could not be checked",
        }, new FindingLocation(path),
            id == "FILE-LINK"
                ? "A junction or symbolic link sits where a config file should be. The scanner never follows links, so it cannot vouch for what is behind it."
                : $"The scanner could not read this {AgentName} file, so it cannot vouch for what it allows.",
            "Open the file location and check the file by hand. If you did not create it, find out what did.",
            evidence: DisplayText.Sanitize(detail), scope: scope, project: project);

    public Finding Add(
        string id,
        Severity severity,
        string title,
        FindingLocation location,
        string why,
        string fix,
        string? evidence = null,
        Confidence confidence = Confidence.Certain,
        ConfigScope? scope = null,
        string? project = null,
        GuardHint? guard = null)
    {
        var finding = new Finding
        {
            RuleId = $"{Prefix}-{id}",
            Agent = Agent,
            Severity = severity,
            Title = title,
            Location = location,
            Evidence = evidence,
            Why = why,
            Fix = fix,
            Confidence = confidence,
            Scope = scope,
            Project = project,
            Guard = guard,
        };

        Findings.Add(finding);
        return finding;
    }

    /// <summary>Parses an MCP server map and runs the shared MCP rules over it.</summary>
    public List<McpServer> ReadServers(JsonElement map, McpOrigin origin, SettingsSource source, string keyPath, McpRuleContext rules)
    {
        var diagnostics = new List<ParseDiagnostic>();
        var servers = McpServerParser.Parse(map, origin, source, keyPath, Context.Reader.Limits.MaxListItems, diagnostics, McpDialect.Generic, Agent);
        foreach (var diagnostic in diagnostics.Where(d => d.Kind is DiagnosticKind.InvisibleCharacters or DiagnosticKind.DuplicateKey or DiagnosticKind.Truncated))
        {
            Add(diagnostic.Kind switch
            {
                DiagnosticKind.InvisibleCharacters => "HIDDEN-CHARS",
                DiagnosticKind.DuplicateKey => "DUPLICATE-KEY",
                _ => "TRUNCATED",
            }, diagnostic.Kind == DiagnosticKind.InvisibleCharacters ? Severity.High : Severity.Medium,
                diagnostic.Kind == DiagnosticKind.InvisibleCharacters ? "A setting hides invisible characters" : diagnostic.Kind == DiagnosticKind.DuplicateKey ? "A setting appears twice" : "Part of a settings file was too big to check",
                source.At(diagnostic.Key), diagnostic.Detail, "Open the file and correct or remove the entry.", scope: source.Scope, project: source.Project);
        }

        foreach (var server in servers)
        {
            McpRules.Evaluate(server, rules with { Prefix = Prefix, AgentName = AgentName }, Findings);
        }

        Servers.AddRange(servers);
        return servers;
    }

    /// <summary>A rule context for this agent; project severity and wording are filled in by the caller.</summary>
    public McpRuleContext McpContext(string? project = null) => new() { Prefix = Prefix, AgentName = AgentName, ProjectRoot = project, UserProfile = Context.Environment.UserProfile };

    /// <summary>Records an install folder or file as evidence, if it exists. Reads nothing.</summary>
    public bool Present(string path, string what, PathConfidence confidence, bool directory = false)
    {
        var probe = Context.Reader.Resolve(path, ignoreNeverRead: true, expectDirectory: directory);
        if (probe.Failure is not null)
        {
            return false;
        }

        Evidence.Add(new AgentEvidence(what, probe.FullPath, confidence));
        return true;
    }

    /// <summary>Reads "version" from a product.json or package.json, if present.</summary>
    public string? ReadVersion(string productJson)
    {
        var read = Context.Reader.ReadAll(productJson, Context.Reader.Limits.MaxConfigBytes);
        if (!read.IsOk)
        {
            return null;
        }

        using var parsed = JsonInput.ParseObject(read.Content, Context.Reader.Limits.MaxJsonDepth);
        return parsed.IsUsable && parsed.Document!.RootElement.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String
            ? DisplayText.Sanitize(v.GetString(), 32)
            : null;
    }

    public AgentReport Report(string? version = null, string? approval = null) => new()
    {
        Agent = Agent,
        Name = AgentName,
        Evidence = Evidence,
        Version = version,
        Running = RunningAgents.Match(Agent, Context.Processes, Context.Environment),
        Servers = Servers,
        Findings = Findings,
        Secrets = Secrets,
        ApprovalSummary = approval,
        Settings = Settings,
    };
}

/// <summary>Small typed accessors over JsonElement that never throw on a wrong type.</summary>
public static class JsonAccess
{
    public static string? Str(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    public static bool? Bool(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v)
            ? v.ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => null }
            : null;

    public static JsonElement? Obj(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Object ? v : null;

    public static JsonElement? Get(this JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v : null;

    public static IEnumerable<(string Value, int Index)> Strings(this JsonElement e, string name, int max) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Take(max).Select((item, i) => (item, i)).Where(t => t.item.ValueKind == JsonValueKind.String).Select(t => (t.item.GetString() ?? string.Empty, t.i))
            : [];
}
