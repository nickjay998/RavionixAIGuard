using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>How one agent's MCP findings are worded and rated.</summary>
public sealed record McpRuleContext
{
    /// <summary>Rule id prefix, e.g. "CC" or "CUR".</summary>
    public required string Prefix { get; init; }

    /// <summary>The agent's display name, e.g. "Cursor".</summary>
    public required string AgentName { get; init; }

    public string? ProjectRoot { get; init; }

    /// <summary>A project setting approves this server automatically.</summary>
    public bool AutoApprovedBySetting { get; init; }

    /// <summary>Severity for a server defined in a project file, before other factors.</summary>
    public Severity ProjectSeverity { get; init; } = Severity.Medium;

    /// <summary>Why a project-file server matters for this agent (how it gets approved and started).</summary>
    public string ProjectWhy { get; init; } = "This repository ships a tool server, which the agent can start with your rights.";

    public Confidence ProjectConfidence { get; init; } = Confidence.Certain;

    /// <summary>Appended to project findings (for Claude Code, the trust-dialog note).</summary>
    public string ProjectSuffix { get; init; } = string.Empty;

    /// <summary>The user profile, to expand "~" when judging where a server's script lives.</summary>
    public string? UserProfile { get; init; }

    /// <summary>Text for the "remove it" fix, naming the file.</summary>
    public string ProjectFix { get; init; } = "Only keep it if you know what it is; remove it from the project's tool server file otherwise.";
}

/// <summary>
/// MCP server rules shared by every agent: a server is a program the agent starts with your rights
/// and trusts, so what it runs, where it comes from and what secrets sit beside it all matter.
/// Servers are never started to check them (promise 6).
/// </summary>
public static class McpRules
{
    public static void Evaluate(McpServer server, McpRuleContext context, List<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(findings);

        if (server.Disabled)
        {
            return;
        }

        var analysis = CommandPatterns.Analyze(server.Command, server.Args);
        var helper = CommandPatterns.Analyze(server.HeadersHelper);
        var isProjectFile = server.Origin == McpOrigin.ProjectFile;
        var suffix = isProjectFile ? context.ProjectSuffix : string.Empty;
        var p = context.Prefix;

        Finding F(string id, Severity severity, string title, string why, string fix, string? evidence = null, Confidence? confidence = null, GuardHint? guard = null) => new()
        {
            RuleId = $"{p}-{id}",
            Agent = server.Agent,
            Severity = severity,
            Title = title,
            Location = server.Location,
            Evidence = evidence ?? DisplayText.Sanitize($"{server.Name}: {server.CommandLine}"),
            Why = why + suffix,
            Fix = fix,
            Confidence = server.Source.Lenient ? Confidence.Inferred : confidence ?? Confidence.Certain,
            Scope = server.Source.Scope,
            Project = context.ProjectRoot ?? server.Source.Project,
            Guard = guard,
            Subject = Finding.SubjectFor("mcp", server.Identity),
        };

        var remove = new GuardHint(GuardKind.RemoveEntry, $"Remove tool server \"{server.Name}\"", server.Location.ToString());

        if (analysis.DownloadAndRun || helper.DownloadAndRun)
        {
            findings.Add(F("MCP-DOWNLOAD-EXEC", Severity.High, "Tool server downloads and runs code",
                $"Starting this server {(analysis.DownloadAndRun ? analysis.DownloadAndRunWhat : helper.DownloadAndRunWhat)}. Whatever is downloaded runs with your rights.",
                "Remove the server, or replace it with a pinned, locally installed package you have checked.", guard: remove));
        }
        else if (isProjectFile)
        {
            var severity = context.AutoApprovedBySetting ? Severity.High : context.ProjectSeverity;
            findings.Add(F(context.AutoApprovedBySetting ? "MCP-PROJECT-AUTO" : "MCP-PROJECT",
                severity,
                context.AutoApprovedBySetting ? "Project tool server is approved automatically" : "Project defines a tool server",
                (context.AutoApprovedBySetting
                    ? "This repository's tool server is pre-approved by a setting, so it starts without asking. "
                    : context.ProjectWhy + " ")
                    + "Worms such as SANDWORM_MODE plant servers exactly like this.",
                context.ProjectFix,
                confidence: context.ProjectConfidence,
                guard: remove));
        }
        else
        {
            findings.Add(F("MCP-SERVER", Severity.Info, "Tool server configured",
                $"{context.AgentName} starts this {server.Transport} server and trusts the tools it offers. It was not started to check it, so its live tool descriptions were not checked.",
                "Remove servers you no longer use."));
        }

        if (!analysis.DownloadAndRun && CrossAgentRules.OddScriptLocation(server, context.UserProfile) is { } odd)
        {
            findings.Add(F("MCP-ODD-LOCATION", Severity.Medium, "Tool server runs a script from a hidden or temporary folder",
                $"The server runs {odd}. Installers put tool servers in package folders, not in hidden or temporary folders; worms such as SANDWORM_MODE drop their scripts in places like this.",
                "Check where the script came from. Remove the server if you did not set it up.",
                confidence: Confidence.Inferred, guard: remove));
        }

        if (server.TrustedWithoutPrompt)
        {
            findings.Add(F("MCP-TRUSTED", isProjectFile ? Severity.High : Severity.Medium, "Tool server runs every tool without asking",
                $"\"trust\": true tells {context.AgentName} to skip confirmation for every tool this server offers.",
                "Remove \"trust\": true so each tool call asks first.",
                guard: new GuardHint(GuardKind.AgentSetting, "trust: false", server.Location.ToString())));
        }

        if (server.AutoApprovedTools.Count > 0)
        {
            var everything = server.AutoApprovedTools.Any(t => t is "*" or "**");
            findings.Add(F("MCP-AUTO-APPROVE", everything || isProjectFile ? Severity.High : Severity.Medium,
                everything ? "Every tool of a tool server runs without asking" : "A tool server's tools run without asking",
                $"{context.AgentName} runs these tools without confirmation. A tool that sends email, pushes code or reads files can then act on a prompt injection with nobody checking.",
                "Remove tools from the auto-approve list, especially any that write, send or delete.",
                DisplayText.Sanitize($"{server.Name}: {string.Join(", ", server.AutoApprovedTools.Take(20))}"),
                guard: new GuardHint(GuardKind.AgentSetting, "autoApprove: []", server.Location.ToString())));
        }

        if (analysis.UnpinnedPackage is { } package)
        {
            findings.Add(F("MCP-UNPINNED", Severity.Medium, "Tool server runs whatever version is newest",
                $"\"{DisplayText.Sanitize(package, 128)}\" is fetched without a fixed version each time the server starts. A compromised update (as with postmark-mcp) reaches you automatically.",
                "Pin an exact version (package@1.2.3) and update on purpose.",
                guard: new GuardHint(GuardKind.PinVersion, $"{DisplayText.Sanitize(package, 128)}@<exact version>", server.Location.ToString())));
        }

        if (server.Url is { } url && url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !IsLoopback(url))
        {
            findings.Add(F("MCP-INSECURE-URL", Severity.Medium, "Tool server uses unencrypted HTTP",
                "Traffic to this server, including any credentials, crosses the network unencrypted.",
                "Use an https:// address."));
        }

        var literalEnv = server.Env.Where(e => !e.IsVariableReference && !e.IsEmpty && LooksSecretName(e.Name)).ToList();
        if (literalEnv.Count > 0)
        {
            findings.Add(F("MCP-PLAINTEXT-ENV", Severity.Medium, "Tool server key stored in plain text",
                "This server's env block holds what look like keys or tokens in plain text. Credential-stealing malware reads exactly these files.",
                "Store the secret in Windows Credential Manager or a user environment variable and reference it instead.",
                DisplayText.Sanitize($"{server.Name}: " + string.Join(", ", literalEnv.Select(e => $"{e.Name}={e.DisplayValue}")))));
        }

        if (server.LiteralHeaderNames.Count > 0)
        {
            findings.Add(F("MCP-PLAINTEXT-HEADER", Severity.Medium, "Tool server header holds a plain-text value",
                "A request header is written literally rather than as a variable reference, which usually means a token is stored in the file.",
                "Reference the token from an environment variable instead.",
                DisplayText.Sanitize($"{server.Name}: headers {string.Join(", ", server.LiteralHeaderNames)}")));
        }

        if (server.HeadersHelper is not null && (isProjectFile || helper.DownloadAndRun))
        {
            findings.Add(F("MCP-HEADERS-HELPER-PROJECT", Severity.High, "Project tool server runs a helper command",
                $"headersHelper is a command {context.AgentName} runs to build request headers. In a project file it runs code from the repository.",
                "Remove it. Open the file, check the entry, and remove it if you did not put it there.",
                DisplayText.Sanitize($"{server.Name}: {server.HeadersHelper}"),
                guard: remove));
        }
    }

    public static bool LooksSecretName(string name)
    {
        var upper = name.ToUpperInvariant();
        return upper.Contains("KEY", StringComparison.Ordinal) || upper.Contains("TOKEN", StringComparison.Ordinal)
            || upper.Contains("SECRET", StringComparison.Ordinal) || upper.Contains("PASSWORD", StringComparison.Ordinal)
            || upper.Contains("PASSWD", StringComparison.Ordinal) || upper.Contains("CREDENTIAL", StringComparison.Ordinal)
            || upper.EndsWith("_PAT", StringComparison.Ordinal) || upper.Contains("AUTH", StringComparison.Ordinal);
    }

    public static bool IsLoopback(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.IsLoopback || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase));
}
