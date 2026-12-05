using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// Gemini CLI: settings.json at system, user and project level, MCP servers (with "trust"), the tool
/// allow-list and the approval mode. Source (checked 2026-10-08):
/// https://geminicli.com/docs/reference/configuration/. YOLO mode is a command-line flag only, so it
/// cannot be seen here; security.disableYoloMode is the setting that blocks it.
/// </summary>
public sealed class GeminiScanner : IAgentScanner
{
    public AgentKind Agent => AgentKind.GeminiCli;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "GEM", "Gemini CLI");
        var env = context.Environment;
        var system = env.GeminiSystemSettingsOverride ?? Path.Combine(env.ProgramData, "gemini-cli", "settings.json");

        var yoloBlocked = false;
        string? approval = null;

        foreach (var (file, scope, label, project) in new[]
        {
            (system, ConfigScope.Managed, "Gemini CLI system settings", (string?)null),
            (Path.Combine(env.UserProfile, ".gemini", "settings.json"), ConfigScope.User, "Gemini CLI settings", null),
        }.Concat(context.Projects.Select(p => (Path.Combine(p, ".gemini", "settings.json"), ConfigScope.Project, "Gemini CLI project settings", (string?)p))))
        {
            using var config = h.Load(file, ConfigFormat.Jsonc, scope, project, what: label);
            if (config is null)
            {
                continue;
            }

            var mode = Settings(h, config, scope, project, ref yoloBlocked);
            if (scope != ConfigScope.Project)
            {
                approval = mode ?? approval;
            }
        }

        CredentialFiles.Report(h, Path.Combine(env.UserProfile, ".gemini", "oauth_creds.json"), "Gemini CLI sign-in file",
            "This file holds your Google sign-in for Gemini CLI in plain text.");

        if (h.Evidence.Count > 0 && !yoloBlocked)
        {
            h.Add("YOLO-NOT-BLOCKED", Severity.Info, "Nothing stops Gemini CLI starting in approve-everything mode", new FindingLocation(system, "/security/disableYoloMode"),
                "Gemini CLI can be started with --yolo, which approves every action. Malware has launched AI CLIs this way. security.disableYoloMode = true in system settings blocks it.",
                "If you do not use YOLO mode, set security.disableYoloMode to true.",
                scope: ConfigScope.Managed,
                guard: new GuardHint(GuardKind.ManagedSetting, "security.disableYoloMode = true", system));
        }

        return h.Report(approval: approval ?? "Gemini CLI asks before tools run unless they are on tools.allowed or a server is trusted.");
    }

    private static string? Settings(AgentHelper h, LoadedConfig config, ConfigScope scope, string? project, ref bool yoloBlocked)
    {
        var root = config.Root;
        var isProject = scope == ConfigScope.Project;
        var note = isProject ? " A repository ships this file." : string.Empty;

        if (root.Obj("security")?.Bool("disableYoloMode") == true && scope != ConfigScope.Project)
        {
            yoloBlocked = true;
            h.Add("LOCK-YOLO", Severity.Ok, "Gemini CLI's approve-everything mode is blocked", new FindingLocation(config.Path, "/security/disableYoloMode"),
                "security.disableYoloMode stops Gemini CLI from running with every action approved.", "Nothing to do.", scope: scope);
        }

        var mode = root.Obj("general")?.Str("defaultApprovalMode");
        if (mode is "auto_edit" or "yolo" or "autoEdit")
        {
            h.Add("APPROVAL-MODE", mode == "yolo" || isProject ? Severity.High : Severity.Medium,
                mode == "yolo" ? "Gemini CLI approves every action" : "Gemini CLI edits files without asking",
                new FindingLocation(config.Path, "/general/defaultApprovalMode"),
                (mode == "yolo" ? "Every action runs without asking." : "File edits are applied without review.") + note,
                "Set general.defaultApprovalMode to \"default\".", $"defaultApprovalMode = {DisplayText.Sanitize(mode, 32)}", scope: scope, project: project);
        }

        if (root.Bool("autoAccept") == true)
        {
            h.Add("AUTO-ACCEPT", isProject ? Severity.High : Severity.Medium, "Gemini CLI runs tools it thinks are safe without asking",
                new FindingLocation(config.Path, "/autoAccept"),
                "The older autoAccept setting runs tool calls it considers safe without asking." + note,
                "Remove it.", "autoAccept = true", Confidence.Inferred, scope, project);
        }

        var tools = root.Obj("tools") is { } t ? t : root;
        var listName = root.Obj("tools") is not null ? "allowed" : "coreTools";
        foreach (var (tool, index) in tools.Strings(listName, h.Context.Reader.Limits.MaxListItems))
        {
            var classification = Classify(tool.Trim());
            if (classification.Risk < RuleRisk.Broad && !(isProject && classification.Risk > RuleRisk.None))
            {
                continue;
            }

            var keyPath = root.Obj("tools") is not null ? JsonPointer.Of("tools", "allowed", index) : JsonPointer.Of("coreTools", index);
            h.Add("TOOL-ALLOWED", PermissionRuleClassifier.SeverityOf(classification.Risk), "Tool runs without asking",
                new FindingLocation(config.Path, keyPath), classification.Explanation + note,
                "Narrow the entry or remove it.", DisplayText.Sanitize(tool, 256), Confidence.Certain, scope, project,
                new GuardHint(GuardKind.RemoveEntry, $"Remove \"{DisplayText.Sanitize(tool, 64)}\" from tools.allowed", config.Path));
        }

        if (root.Obj("mcpServers") is { } servers)
        {
            h.ReadServers(servers, isProject ? McpOrigin.ProjectFile : scope == ConfigScope.Managed ? McpOrigin.Managed : McpOrigin.User,
                AgentHelper.Source(config, scope, "Gemini CLI settings", project), JsonPointer.Of("mcpServers"), h.McpContext(project) with
                {
                    ProjectWhy = "This repository's Gemini settings define a tool server, which Gemini CLI starts with your rights.",
                    ProjectFix = "Remove it from .gemini/settings.json unless you know what it is.",
                });
        }

        return mode is null ? null : $"approval mode {DisplayText.Sanitize(mode, 32)}";
    }

    /// <summary>Gemini tool names mapped onto the shared classifier: run_shell_command(x) is a shell prefix.</summary>
    internal static RuleClassification Classify(string tool)
    {
        var open = tool.IndexOf('(', StringComparison.Ordinal);
        var name = open < 0 ? tool : tool[..open];
        var argument = open < 0 || !tool.EndsWith(')') ? null : tool[(open + 1)..^1].Trim();

        return name switch
        {
            "run_shell_command" or "ShellTool" => argument is null or "" or "*"
                ? new RuleClassification(RuleRisk.Dangerous, "Any shell command runs without asking.")
                : PermissionRuleClassifier.Classify($"Bash({argument}:*)"),
            "write_file" or "replace" or "WriteFileTool" or "EditTool" => new RuleClassification(RuleRisk.Broad, "Gemini CLI can change files without asking."),
            "web_fetch" or "WebFetchTool" => new RuleClassification(RuleRisk.Broad, "Gemini CLI can fetch any web page without asking, which is a way to send data out."),
            _ => RuleClassification.Harmless,
        };
    }
}
