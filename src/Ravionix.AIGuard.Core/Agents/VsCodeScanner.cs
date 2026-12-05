using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Policy;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// VS Code with GitHub Copilot: the auto-approve settings (user, profiles and workspace), MCP servers
/// in mcp.json, enterprise policy, and AI extensions as evidence. Sources (checked 2026-10-08):
/// https://code.visualstudio.com/docs/copilot/reference/copilot-settings,
/// https://code.visualstudio.com/docs/copilot/reference/mcp-configuration,
/// https://code.visualstudio.com/docs/enterprise/policies. The user mcp.json path and the install
/// path are inferred.
/// <para>
/// CVE-2025-53773: a prompt injection made Copilot write "chat.tools.autoApprove": true into the
/// workspace's .vscode/settings.json, after which every tool ran without asking. The legacy key is no
/// longer documented, but older builds honour it, so it is still flagged.
/// </para>
/// </summary>
public sealed class VsCodeScanner : IAgentScanner
{
    public const string PolicyKey = @"Software\Policies\Microsoft\VSCode";

    /// <summary>Extension ids of AI agents, shown as evidence. Ids are inferred from marketplace listings.</summary>
    public static readonly IReadOnlyDictionary<string, string> AiExtensions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["github.copilot"] = "GitHub Copilot",
        ["github.copilot-chat"] = "GitHub Copilot Chat",
        ["anthropic.claude-code"] = "Claude Code for VS Code",
        ["saoudrizwan.claude-dev"] = "Cline",
        ["rooveterinaryinc.roo-cline"] = "Roo Code",
        ["continue.continue"] = "Continue",
        ["openai.chatgpt"] = "Codex (OpenAI)",
        ["google.geminicodeassist"] = "Gemini Code Assist",
        ["codeium.codeium"] = "Windsurf / Codeium",
        ["amazonwebservices.amazon-q-vscode"] = "Amazon Q",
        ["kilocode.kilo-code"] = "Kilo Code",
    };

    public AgentKind Agent => AgentKind.VsCodeCopilot;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "VSC", "VS Code (Copilot)");
        var env = context.Environment;

        var version = h.ReadVersion(Path.Combine(env.LocalAppData, "Programs", "Microsoft VS Code", "resources", "app", "product.json"));

        foreach (var product in new[] { "Code", "Code - Insiders" })
        {
            var user = Path.Combine(env.AppData, product, "User");
            UserFolder(h, user, product);

            var profiles = new SafeDirectoryLister(context.Reader).Walk(Path.Combine(user, "profiles"), maxDepth: 0);
            foreach (var profile in profiles.Entries.Where(e => e.IsDirectory))
            {
                UserFolder(h, profile.FullPath, $"{product} profile {DisplayText.Sanitize(profile.Name, 64)}");
            }
        }

        foreach (var project in context.Projects)
        {
            using (var settings = h.Load(Path.Combine(project, ".vscode", "settings.json"), ConfigFormat.Jsonc, ConfigScope.Project, project, what: "VS Code workspace settings"))
            {
                if (settings is not null)
                {
                    Settings(h, settings, ConfigScope.Project, project);
                }
            }

            using var mcp = h.Load(Path.Combine(project, ".vscode", "mcp.json"), ConfigFormat.Jsonc, ConfigScope.Project, project, what: "VS Code workspace tool server config");
            if (mcp is not null)
            {
                Servers(h, mcp, McpOrigin.ProjectFile, ConfigScope.Project, project);
            }
        }

        foreach (var (id, name, folder) in Extensions(context))
        {
            h.Evidence.Add(new AgentEvidence($"Extension {name} ({id})", folder, PathConfidence.Inferred));
        }

        Policy(context, h);

        return h.Report(version, "Copilot asks before running tools unless an auto-approve setting says otherwise.");
    }

    /// <summary>AI extensions installed for VS Code (and its forks), from extension folder names. Reads no extension code.</summary>
    public static IEnumerable<(string Id, string Name, string Folder)> Extensions(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var lister = new SafeDirectoryLister(context.Reader);
        foreach (var root in new[] { ".vscode", ".vscode-insiders", ".cursor", ".windsurf" })
        {
            foreach (var entry in lister.Walk(Path.Combine(context.Environment.UserProfile, root, "extensions"), maxDepth: 0).Entries.Where(e => e.IsDirectory))
            {
                // Folder names are "publisher.name-1.2.3", or "publisher.name-1.2.3-win32-x64" for platform builds:
                // the id ends at the first dash followed by a digit.
                var dash = -1;
                for (var i = entry.Name.IndexOf('.', StringComparison.Ordinal) + 1; i > 0 && i < entry.Name.Length - 1; i++)
                {
                    if (entry.Name[i] == '-' && char.IsAsciiDigit(entry.Name[i + 1]))
                    {
                        dash = i;
                        break;
                    }
                }

                var id = dash > 0 ? entry.Name[..dash] : entry.Name;
                if (AiExtensions.TryGetValue(id, out var name))
                {
                    yield return (id.ToLowerInvariant(), name, entry.FullPath);
                }
            }
        }
    }

    private static void UserFolder(AgentHelper h, string folder, string label)
    {
        using (var settings = h.Load(Path.Combine(folder, "settings.json"), ConfigFormat.Jsonc, ConfigScope.User, what: $"{label} settings"))
        {
            if (settings is not null)
            {
                Settings(h, settings, ConfigScope.User, project: null);
            }
        }

        using var mcp = h.Load(Path.Combine(folder, "mcp.json"), ConfigFormat.Jsonc, ConfigScope.User, confidence: PathConfidence.Inferred, what: $"{label} tool server config");
        if (mcp is not null)
        {
            Servers(h, mcp, McpOrigin.User, ConfigScope.User, project: null);
        }
    }

    private static void Servers(AgentHelper h, LoadedConfig mcp, McpOrigin origin, ConfigScope scope, string? project)
    {
        var key = mcp.Root.Obj("servers") is not null ? "servers" : "mcpServers";
        if (mcp.Root.Obj(key) is { } servers)
        {
            h.ReadServers(servers, origin, AgentHelper.Source(mcp, scope, "VS Code tool server config", project), JsonPointer.Of(key), h.McpContext(project) with
            {
                ProjectWhy = "This repository ships a tool server in .vscode/mcp.json. VS Code asks you to trust it the first time it starts.",
                ProjectFix = "Only trust it if you know what it is. Remove it from .vscode/mcp.json otherwise.",
            });
        }
    }

    private static void Settings(AgentHelper h, LoadedConfig settings, ConfigScope scope, string? project)
    {
        var isProject = scope == ConfigScope.Project;
        var where = isProject
            ? " A workspace settings file is setting this. In CVE-2025-53773 a prompt injection wrote exactly this kind of setting into .vscode/settings.json."
            : string.Empty;
        var root = settings.Root;

        Finding Flag(string id, Severity severity, string title, string key, string why, string fix, Confidence confidence = Confidence.Certain, GuardHint? guard = null) =>
            h.Add(id, severity, title, new FindingLocation(settings.Path, JsonPointer.Of(key)), why + where, fix,
                $"\"{key}\": {DisplayText.Sanitize(root.GetProperty(key).GetRawText(), 200)}", confidence, scope, project, guard);

        if (IsTrue(root, "chat.tools.global.autoApprove"))
        {
            Flag("YOLO", Severity.High, "Copilot in VS Code runs every tool without asking", "chat.tools.global.autoApprove",
                "Every tool call, including terminal commands and file edits, runs without confirmation.",
                "Set it to false. Approve tools one at a time instead.",
                guard: new GuardHint(GuardKind.ManagedSetting, "Policy ChatToolsAutoApprove = 0", @"HKLM\" + PolicyKey));
        }

        if (IsTrue(root, "chat.tools.autoApprove"))
        {
            Flag("YOLO-LEGACY", Severity.High, "An old setting lets Copilot run every tool without asking", "chat.tools.autoApprove",
                "Older Copilot Chat versions run every tool without asking when this is true. Current versions renamed it, but an outdated install still honours it.",
                "Delete the setting and update VS Code and Copilot Chat.", Confidence.VersionDependent,
                new GuardHint(GuardKind.ManagedSetting, "Policy ChatToolsAutoApprove = 0", @"HKLM\" + PolicyKey));
        }

        if (root.Str("chat.permissions.default") is "autoApprove" or "autopilot")
        {
            Flag("PERMISSIONS-DEFAULT", Severity.High, "Copilot's default is to approve actions itself", "chat.permissions.default",
                "With this default, Copilot approves tool calls without asking you.",
                "Set chat.permissions.default back to asking.");
        }

        if (IsTrue(root, "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions"))
        {
            Flag("CLAUDE-SKIP-PERMISSIONS", Severity.High, "Copilot's Claude agent may run without asking", "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions",
                "Lets the Claude agent inside Copilot run without permission prompts.",
                "Set it to false.");
        }

        foreach (var key in new[] { "chat.tools.edits.autoApprove", "chat.tools.urls.autoApprove" })
        {
            if (root.Get(key) is { } value && (value.ValueKind == JsonValueKind.True || (value.ValueKind == JsonValueKind.Object && value.EnumerateObject().Any(p => p.Value.ValueKind == JsonValueKind.True && p.Name is "**" or "*" or "**/*" or "/.*/"))))
            {
                Flag(key.Contains("edits", StringComparison.Ordinal) ? "EDITS-AUTO" : "URLS-AUTO", isProject ? Severity.High : Severity.Medium,
                    key.Contains("edits", StringComparison.Ordinal) ? "Copilot edits files without asking" : "Copilot fetches web pages without asking",
                    key,
                    key.Contains("edits", StringComparison.Ordinal)
                        ? "File edits matching this setting are applied without review."
                        : "Web requests matching this setting run without review, which is a way to send data out.",
                    "Remove the broad entry.");
            }
        }

        if (root.Obj("chat.tools.terminal.autoApprove") is { } terminal)
        {
            foreach (var rule in terminal.EnumerateObject().Take(h.Context.Reader.Limits.MaxListItems))
            {
                if (rule.Value.ValueKind != JsonValueKind.True && !(rule.Value.ValueKind == JsonValueKind.Object && rule.Value.Bool("approve") == true))
                {
                    // false only prompts; it does not block (VS Code docs). Nothing to flag.
                    continue;
                }

                var pattern = rule.Name.Trim();
                RuleClassification classification;
                if (pattern.Length > 1 && pattern.StartsWith('/') && pattern.LastIndexOf('/') > 0)
                {
                    var body = pattern[1..pattern.LastIndexOf('/')];
                    classification = body is ".*" or ".+" or "^.*$" or "^.+$" or "" or "^" or ".*?"
                        ? new RuleClassification(RuleRisk.Dangerous, "This pattern matches every terminal command, so all of them run without asking.")
                        : new RuleClassification(RuleRisk.Notable, "A pattern of terminal commands runs without asking. Patterns are easy to get wrong, so check what it matches.");
                }
                else
                {
                    classification = PermissionRuleClassifier.Classify($"Bash({pattern}:*)");
                }

                if (classification.Risk == RuleRisk.None || (classification.Risk == RuleRisk.Notable && !isProject))
                {
                    continue;
                }

                h.Add("TERMINAL-AUTO", PermissionRuleClassifier.SeverityOf(classification.Risk) == Severity.Info && isProject ? Severity.Medium : PermissionRuleClassifier.SeverityOf(classification.Risk),
                    "Terminal command pre-approved", new FindingLocation(settings.Path, JsonPointer.Of("chat.tools.terminal.autoApprove", rule.Name)),
                    classification.Explanation + " (A false entry in this list only prompts; it does not block.)" + where,
                    "Narrow the entry to the exact command you need, or remove it.", DisplayText.Sanitize(pattern, 256),
                    Confidence.Certain, scope, project,
                    new GuardHint(GuardKind.RemoveEntry, $"Remove \"{DisplayText.Sanitize(pattern, 64)}\" from chat.tools.terminal.autoApprove", settings.Path));
            }
        }

        if (IsTrue(root, "chat.mcp.discovery.enabled"))
        {
            Flag("MCP-DISCOVERY", Severity.Info, "VS Code imports other apps' tool servers", "chat.mcp.discovery.enabled",
                "VS Code also loads tool servers configured for Claude Desktop and other tools, so a server added to any of them reaches Copilot too.",
                "Turn discovery off if you want VS Code to use only its own list.");
        }
    }

    private static void Policy(AgentScanContext context, AgentHelper h)
    {
        foreach (var hive in new[] { PolicyHive.LocalMachine, PolicyHive.CurrentUser })
        {
            var value = context.Registry.ReadDword(hive, PolicyKey, "ChatToolsAutoApprove");
            if (value.Status == PolicyValueStatus.Ok && value.Value == "0")
            {
                h.Add("POLICY-NO-AUTOAPPROVE", Severity.Ok, "Your administrator stops Copilot approving everything",
                    new FindingLocation(value.DisplayPath, "ChatToolsAutoApprove"),
                    "An administrator policy stops chat.tools.global.autoApprove from taking effect.", "Nothing to do.",
                    "ChatToolsAutoApprove = 0", scope: ConfigScope.Managed);
            }
        }
    }

    private static bool IsTrue(JsonElement root, string key) => root.Get(key) is { ValueKind: JsonValueKind.True };
}
