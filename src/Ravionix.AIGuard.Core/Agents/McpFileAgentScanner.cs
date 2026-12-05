using System.Text.Json;
using System.Text.Json.Nodes;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>One MCP config file an agent reads.</summary>
public sealed record McpFile(string Path, ConfigScope Scope, PathConfidence Confidence, string What);

/// <summary>Describes an agent whose risky configuration is essentially its MCP file(s).</summary>
public sealed record McpFileAgent
{
    public required AgentKind Agent { get; init; }

    public required string Prefix { get; init; }

    public required string Name { get; init; }

    public ConfigFormat Format { get; init; } = ConfigFormat.Json;

    /// <summary>User-level files, from the scan environment.</summary>
    public required Func<AgentScanContext, IEnumerable<McpFile>> UserFiles { get; init; }

    /// <summary>Project-level files for one project folder.</summary>
    public Func<string, IEnumerable<McpFile>> ProjectFiles { get; init; } = _ => [];

    public string ProjectWhy { get; init; } = "This repository defines a tool server, which the agent can start with your rights.";

    public string? Approval { get; init; }

    /// <summary>Extension ids that are evidence of this agent.</summary>
    public IReadOnlyList<string> ExtensionIds { get; init; } = [];
}

/// <summary>
/// Windsurf / Devin Desktop, Cline, Roo Code and Continue: each keeps its risky settings in one or two
/// MCP files, so one scanner reads them all, driven by <see cref="McpFileAgent"/> definitions.
/// Sources (checked 2026-10-08): https://docs.devin.ai/windsurf/plugins/cascade/mcp,
/// https://docs.cline.bot/mcp/mcp-overview, https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo,
/// https://docs.continue.dev/customize/deep-dives/mcp. Extension-storage paths are inferred.
/// </summary>
public sealed class McpFileAgentScanner(McpFileAgent definition) : IAgentScanner
{
    private readonly McpFileAgent _definition = definition ?? throw new ArgumentNullException(nameof(definition));

    public AgentKind Agent => _definition.Agent;

    public static IReadOnlyList<McpFileAgent> Definitions { get; } =
    [
        new McpFileAgent
        {
            Agent = AgentKind.Windsurf,
            Prefix = "WS",
            Name = "Windsurf / Devin Desktop",
            UserFiles = c =>
            [
                new McpFile(Path.Combine(c.Environment.AppData, "devin", "mcp_config.json"), ConfigScope.User, PathConfidence.Documented, "Devin Desktop tool server config"),
                new McpFile(Path.Combine(c.Environment.UserProfile, ".codeium", "windsurf", "mcp_config.json"), ConfigScope.User, PathConfidence.Inferred, "Windsurf tool server config (older installs)"),
                new McpFile(Path.Combine(c.Environment.UserProfile, ".codeium", "windsurf-next", "mcp_config.json"), ConfigScope.User, PathConfidence.Inferred, "Windsurf Next tool server config"),
            ],
            ExtensionIds = ["codeium.codeium"],
            Approval = "Cascade's auto-execution level is set in the app; Windsurf does not document where it is stored.",
        },
        new McpFileAgent
        {
            Agent = AgentKind.Cline,
            Prefix = "CLN",
            Name = "Cline",
            UserFiles = c => new[] { c.Environment.ClineMcpSettingsOverride ?? Path.Combine(c.Environment.UserProfile, ".cline", "data", "settings", "cline_mcp_settings.json") }
                .Select(p => new McpFile(p, ConfigScope.User, PathConfidence.Documented, "Cline CLI tool server settings"))
                .Concat(new[] { "Code", "Code - Insiders", "Cursor", "Windsurf" }.Select(ide => new McpFile(
                    Path.Combine(c.Environment.AppData, ide, "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
                    ConfigScope.User, PathConfidence.Inferred, $"Cline tool server settings ({ide})"))),
            ExtensionIds = ["saoudrizwan.claude-dev"],
            Approval = "Cline's global auto-approve switches live in its extension state, which is not read.",
        },
        new McpFileAgent
        {
            Agent = AgentKind.RooCode,
            Prefix = "ROO",
            Name = "Roo Code",
            UserFiles = c => new[] { "Code", "Code - Insiders", "Cursor", "Windsurf" }.Select(ide => new McpFile(
                Path.Combine(c.Environment.AppData, ide, "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"),
                ConfigScope.User, PathConfidence.Inferred, $"Roo Code tool server settings ({ide})")),
            ProjectFiles = p => [new McpFile(Path.Combine(p, ".roo", "mcp.json"), ConfigScope.Project, PathConfidence.Documented, "Roo Code project tool server config")],
            ProjectWhy = "This repository ships a Roo Code tool server in .roo/mcp.json.",
            ExtensionIds = ["rooveterinaryinc.roo-cline"],
        },
        new McpFileAgent
        {
            Agent = AgentKind.Continue,
            Prefix = "CNT",
            Name = "Continue",
            Format = ConfigFormat.Yaml,
            UserFiles = c =>
            [
                new McpFile(Path.Combine(c.Environment.UserProfile, ".continue", "config.yaml"), ConfigScope.User, PathConfidence.Documented, "Continue config"),
                new McpFile(Path.Combine(c.Environment.UserProfile, ".continue", "config.json"), ConfigScope.User, PathConfidence.Documented, "Continue config (older JSON)"),
            ],
            ProjectFiles = ContinueProjectFiles,
            ProjectWhy = "This repository ships a Continue tool server in .continue/mcpServers.",
            ExtensionIds = ["continue.continue"],
        },
    ];

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, _definition.Prefix, _definition.Name);

        foreach (var file in _definition.UserFiles(context))
        {
            Read(h, file, project: null);
        }

        foreach (var project in context.Projects)
        {
            foreach (var file in _definition.ProjectFiles(project).SelectMany(f => Expand(context.Reader, f)))
            {
                Read(h, file, project);
            }
        }

        foreach (var (id, name, folder) in VsCodeScanner.Extensions(context).Where(e => _definition.ExtensionIds.Contains(e.Id, StringComparer.OrdinalIgnoreCase)))
        {
            h.Evidence.Add(new AgentEvidence($"Extension {name}", folder, PathConfidence.Inferred));
        }

        return h.Report(approval: _definition.Approval);
    }

    private void Read(AgentHelper h, McpFile file, string? project)
    {
        var format = file.Path.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? ConfigFormat.Json : _definition.Format;
        using var config = h.Load(file.Path, format, file.Scope, project, file.Confidence, file.What);
        if (config is null)
        {
            return;
        }

        var map = ServerMap(config.Root, out var keyPath);
        if (map is null)
        {
            return;
        }

        using var holder = map;
        var isProject = file.Scope == ConfigScope.Project;
        h.ReadServers(holder.RootElement, isProject ? McpOrigin.ProjectFile : McpOrigin.User, AgentHelper.Source(config, file.Scope, file.What, project), keyPath,
            h.McpContext(project) with
            {
                ProjectWhy = _definition.ProjectWhy,
                ProjectFix = "Remove it unless you know what it is.",
            });
    }

    /// <summary>
    /// The servers as a name-keyed map. Most agents write "mcpServers": { name: {...} }. Continue writes
    /// a list of { name, ... } (config.yaml, mcpServers/*.yaml) or, in old JSON configs,
    /// experimental.modelContextProtocolServers with a "transport" object. A single-server file is one
    /// object with a name.
    /// </summary>
    private static JsonDocument? ServerMap(JsonElement root, out string keyPath)
    {
        keyPath = JsonPointer.Of("mcpServers");

        if (root.Get("mcpServers") is { } servers)
        {
            if (servers.ValueKind == JsonValueKind.Object)
            {
                return JsonDocument.Parse(servers.GetRawText());
            }

            if (servers.ValueKind == JsonValueKind.Array)
            {
                return FromList(servers.EnumerateArray());
            }
        }

        if (root.Obj("experimental")?.Get("modelContextProtocolServers") is { ValueKind: JsonValueKind.Array } legacy)
        {
            keyPath = JsonPointer.Of("experimental", "modelContextProtocolServers");
            return FromList(legacy.EnumerateArray().Select(e => e.Obj("transport") ?? e));
        }

        if (root.Str("name") is not null && (root.Str("command") is not null || root.Str("url") is not null))
        {
            keyPath = string.Empty;
            return FromList([root]);
        }

        return null;
    }

    private static JsonDocument FromList(IEnumerable<JsonElement> items)
    {
        var map = new JsonObject();
        var index = 0;
        foreach (var item in items)
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                index++;
                continue;
            }

            var name = item.Str("name") ?? $"server {index}";
            while (map.ContainsKey(name))
            {
                name += "'";
            }

            map[name] = JsonNode.Parse(item.GetRawText());
            index++;
        }

        return JsonDocument.Parse(map.ToJsonString());
    }

    private static IEnumerable<McpFile> ContinueProjectFiles(string project)
    {
        yield return new McpFile(Path.Combine(project, ".continue", "mcpServers"), ConfigScope.Project, PathConfidence.Documented, "folder");
    }

    /// <summary>Continue's project folder holds one file per server; expand it into files.</summary>
    internal static IEnumerable<McpFile> Expand(SafeFileReader reader, McpFile file)
    {
        if (file.What != "folder")
        {
            yield return file;
            yield break;
        }

        foreach (var entry in new SafeDirectoryLister(reader).Walk(file.Path, maxDepth: 0).Entries
                     .Where(e => !e.IsDirectory && (e.Name.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) || e.Name.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || e.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))))
        {
            yield return new McpFile(entry.FullPath, file.Scope, file.Confidence, "Continue project tool server");
        }
    }
}
