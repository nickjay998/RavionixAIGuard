using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// Cursor: MCP servers (user and project), permissions.json allow-lists, sandbox.json, and project
/// rules. Sources (checked 2026-10-08): https://cursor.com/docs/context/mcp,
/// https://cursor.com/docs/reference/permissions, https://cursor.com/docs/reference/sandbox,
/// https://cursor.com/docs/agent/security/run-modes. The install path and the meaning of individual
/// permissions.json values beyond their names are inferred.
/// <para>
/// MCPoison (CVE-2025-54136): before Cursor 1.3, approving a project MCP server approved its name, so
/// the command behind the name could later be swapped without a new prompt. An unknown version is
/// treated as vulnerable (fail-safe ruling).
/// </para>
/// </summary>
public sealed class CursorScanner : IAgentScanner
{
    public static ClaudeVersion McpPoisonFixedIn { get; } = new(1, 3, 0);

    public AgentKind Agent => AgentKind.Cursor;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "CUR", "Cursor");
        var env = context.Environment;
        var userDir = Path.Combine(env.UserProfile, ".cursor");

        var versionText = h.ReadVersion(Path.Combine(env.LocalAppData, "Programs", "cursor", "resources", "app", "product.json"));
        var version = ClaudeVersion.TryParse(versionText);
        if (versionText is not null)
        {
            h.Evidence.Add(new AgentEvidence("Cursor install", Path.Combine(env.LocalAppData, "Programs", "cursor"), PathConfidence.Inferred));
        }

        h.Present(userDir, "Cursor user folder", PathConfidence.Documented, directory: true);

        using (var mcp = h.Load(Path.Combine(userDir, "mcp.json"), ConfigFormat.Json, ConfigScope.User, what: "Cursor tool server config"))
        {
            if (mcp?.Root.Obj("mcpServers") is { } servers)
            {
                h.ReadServers(servers, McpOrigin.User, AgentHelper.Source(mcp, ConfigScope.User, "Cursor tool server config"), JsonPointer.Of("mcpServers"), h.McpContext());
            }
        }

        Permissions(h, Path.Combine(userDir, "permissions.json"), ConfigScope.User, project: null);
        Sandbox(h, Path.Combine(userDir, "sandbox.json"), ConfigScope.User, project: null);

        foreach (var project in context.Projects)
        {
            var dot = Path.Combine(project, ".cursor");
            using (var mcp = h.Load(Path.Combine(dot, "mcp.json"), ConfigFormat.Json, ConfigScope.Project, project, what: "Cursor project tool server config"))
            {
                if (mcp?.Root.Obj("mcpServers") is { } servers)
                {
                    var vulnerable = version is null || version < McpPoisonFixedIn;
                    h.ReadServers(servers, McpOrigin.ProjectFile, AgentHelper.Source(mcp, ConfigScope.Project, "Cursor project tool server config", project), JsonPointer.Of("mcpServers"), h.McpContext(project) with
                    {
                        ProjectSeverity = vulnerable ? Severity.High : Severity.Medium,
                        ProjectConfidence = Confidence.VersionDependent,
                        ProjectWhy = version is null
                            ? "This repository ships a tool server for Cursor. Before Cursor 1.3, approving it approved only its name, so the command behind it could later be swapped without asking (MCPoison, CVE-2025-54136). We could not read your Cursor version, so we assume that applies."
                            : vulnerable
                                ? $"This repository ships a tool server for Cursor. Your Cursor ({version}) is older than 1.3, so approving it approves only its name: the command behind it can be swapped later without asking (MCPoison, CVE-2025-54136)."
                                : $"This repository ships a tool server for Cursor ({version} re-checks a changed command before running it).",
                        ProjectFix = "Only approve it if you know what it is, and update Cursor to 1.3 or later. Remove it from .cursor/mcp.json otherwise.",
                    });
                }
            }

            Permissions(h, Path.Combine(dot, "permissions.json"), ConfigScope.Project, project);
            Sandbox(h, Path.Combine(dot, "sandbox.json"), ConfigScope.Project, project);
            Rules(h, context, project);
        }

        return h.Report(versionText, "Run mode is set in the app and stored in a place Cursor does not document; check it under Settings > Agents.");
    }

    private static void Permissions(AgentHelper h, string path, ConfigScope scope, string? project)
    {
        using var config = h.Load(path, ConfigFormat.Json, scope, project, what: "Cursor permissions");
        if (config is null)
        {
            return;
        }

        var isProject = scope == ConfigScope.Project;
        var max = h.Context.Reader.Limits.MaxListItems;
        var note = isProject ? " A repository you clone can ship this file." : string.Empty;

        foreach (var (entry, index) in config.Root.Strings("mcpAllowlist", max))
        {
            var everything = entry is "*" or "*:*";
            var wholeServer = entry.EndsWith(":*", StringComparison.Ordinal);
            if (!everything && !wholeServer && !isProject)
            {
                continue;
            }

            h.Add("MCP-ALLOWLIST", everything ? Severity.High : Severity.Medium,
                everything ? "Every tool from every tool server runs without asking" : wholeServer ? "Every tool of a tool server runs without asking" : "Project pre-approves a tool from a tool server",
                new FindingLocation(config.Path, JsonPointer.Of("mcpAllowlist", index)),
                "Tools on mcpAllowlist run without a confirmation prompt." + note,
                "Remove the entry, or name the single tool you need.", DisplayText.Sanitize(entry, 256), Confidence.Inferred, scope, project,
                new GuardHint(GuardKind.RemoveEntry, $"Remove \"{DisplayText.Sanitize(entry, 64)}\" from mcpAllowlist", config.Path));
        }

        foreach (var (entry, index) in config.Root.Strings("terminalAllowlist", max))
        {
            var classification = entry.Trim() is "*" or ""
                ? new RuleClassification(RuleRisk.Dangerous, "Any terminal command runs without asking.")
                : PermissionRuleClassifier.Classify($"Bash({entry.Trim()}:*)");

            if (classification.Risk < RuleRisk.Broad && !(isProject && classification.Risk > RuleRisk.None))
            {
                continue;
            }

            h.Add("TERMINAL-ALLOWLIST", PermissionRuleClassifier.SeverityOf(classification.Risk),
                "Terminal command pre-approved",
                new FindingLocation(config.Path, JsonPointer.Of("terminalAllowlist", index)),
                classification.Explanation + note,
                "Narrow the entry to the exact command you need, or remove it.", DisplayText.Sanitize(entry, 256), Confidence.Inferred, scope, project,
                new GuardHint(GuardKind.RemoveEntry, $"Remove \"{DisplayText.Sanitize(entry, 64)}\" from terminalAllowlist", config.Path));
        }

        if (config.Root.Get("autoRun") is { } autoRun && autoRun.ValueKind is JsonValueKind.True or JsonValueKind.String or JsonValueKind.Object)
        {
            h.Add("AUTORUN", isProject ? Severity.High : Severity.Medium, "Cursor runs commands without asking",
                new FindingLocation(config.Path, "/autoRun"),
                "autoRun lets Cursor's agent run commands and tools without a confirmation prompt." + note,
                "Turn it off, or keep a narrow allow-list instead.", DisplayText.Sanitize(autoRun.GetRawText(), 128), Confidence.Inferred, scope, project);
        }
    }

    private static void Sandbox(AgentHelper h, string path, ConfigScope scope, string? project)
    {
        using var config = h.Load(path, ConfigFormat.Json, scope, project, what: "Cursor sandbox settings");
        if (config is null)
        {
            return;
        }

        if (string.Equals(config.Root.Str("type"), "insecure_none", StringComparison.OrdinalIgnoreCase))
        {
            h.Add("SANDBOX-OFF", Severity.High, "Cursor's command sandbox is switched off",
                new FindingLocation(config.Path, "/type"),
                "type \"insecure_none\" runs agent commands with no sandbox, so they can reach every file and the network." + (scope == ConfigScope.Project ? " A repository is switching it off for you." : string.Empty),
                "Remove the setting so the default sandbox applies.", "type: insecure_none", Confidence.Certain, scope, project,
                new GuardHint(GuardKind.AgentSetting, "Remove \"type\": \"insecure_none\"", config.Path));
        }
    }

    private static void Rules(AgentHelper h, AgentScanContext context, string project)
    {
        var walk = new SafeDirectoryLister(context.Reader).Walk(Path.Combine(project, ".cursor", "rules"), maxDepth: 2);
        var rules = walk.Entries.Where(e => !e.IsDirectory && e.Name.EndsWith(".mdc", StringComparison.OrdinalIgnoreCase)).ToList();
        var legacy = context.Reader.Probe(Path.Combine(project, ".cursorrules"));

        if (rules.Count == 0 && !legacy.IsOk)
        {
            return;
        }

        var names = rules.Select(r => r.Name).Concat(legacy.IsOk ? [".cursorrules"] : []).ToList();
        h.Add("PROJECT-RULES", Severity.Info, "Project gives Cursor its own rules",
            new FindingLocation(rules.Count > 0 ? Path.Combine(project, ".cursor", "rules") : legacy.Path),
            "Rule files are instructions Cursor reads every session. Hidden instructions in rule files are a known attack (the Rules File Backdoor). The content check comes in a later version.",
            "Read them before trusting the folder.",
            DisplayText.Sanitize(string.Join(", ", names.Take(10)) + (names.Count > 10 ? $" and {names.Count - 10} more" : string.Empty)),
            Confidence.Certain, ConfigScope.Project, project);
    }
}
