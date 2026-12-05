using System.Text.Json;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// OpenAI Codex: config.toml (user, managed, trusted projects), requirements.toml (admin caps), MCP
/// servers, profiles, notify commands and model providers. Sources (checked 2026-10-08):
/// https://learn.chatgpt.com/docs/config-file/config-reference,
/// https://learn.chatgpt.com/docs/enterprise/managed-configuration.
/// <para>
/// The dangerous combination is approval_policy = "never" with sandbox_mode = "danger-full-access":
/// Codex then neither asks nor confines anything. That is what s1ngularity-style malware switches on.
/// </para>
/// </summary>
public sealed class CodexScanner : IAgentScanner
{
    public AgentKind Agent => AgentKind.Codex;

    public AgentReport Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var h = new AgentHelper(context, Agent, "CDX", "Codex");
        var home = context.Environment.CodexHome;

        var requirements = Requirements(h, Path.Combine(context.Environment.ProgramData, "OpenAI", "Codex", "requirements.toml"));
        string? approval = null;

        foreach (var (file, scope, label) in new[]
        {
            (Path.Combine(home, "managed_config.toml"), ConfigScope.Managed, "Codex managed config"),
            (Path.Combine(home, "config.toml"), ConfigScope.User, "Codex config"),
        })
        {
            using var config = h.Load(file, ConfigFormat.Toml, scope, what: label);
            if (config is not null)
            {
                // Managed config is read first, so its values win.
                foreach (var key in new[] { "approval_policy", "sandbox_mode" })
                {
                    var value = config.Root.Str(key) ?? (config.Root.Get(key) is { ValueKind: JsonValueKind.Object } ? "granular" : null);
                    if (value is not null)
                    {
                        h.Settings.TryAdd(key, DisplayText.Sanitize(value, 32));
                    }
                }

                approval ??= Config(h, config, scope, project: null, requirements)
                    ?? "approval_policy and sandbox_mode not set, so Codex's defaults apply (asks when needed, workspace sandbox)";
            }
        }

        foreach (var project in context.Projects)
        {
            using var config = h.Load(Path.Combine(project, ".codex", "config.toml"), ConfigFormat.Toml, ConfigScope.Project, project, what: "Codex project config");
            if (config is not null)
            {
                Config(h, config, ConfigScope.Project, project, requirements);
            }
        }

        CredentialFiles.Report(h, Path.Combine(home, "auth.json"), "Codex sign-in file (auth.json)",
            "This file holds your Codex/OpenAI sign-in in plain text.");
        return h.Report(approval: approval);
    }

    /// <summary>What requirements.toml permits. Empty sets mean no cap.</summary>
    private sealed record Caps(HashSet<string> Approvals, HashSet<string> Sandboxes);

    private static Caps Requirements(AgentHelper h, string path)
    {
        var caps = new Caps(new HashSet<string>(StringComparer.Ordinal), new HashSet<string>(StringComparer.Ordinal));
        using var config = h.Load(path, ConfigFormat.Toml, ConfigScope.Managed, what: "Codex requirements (admin caps)");
        if (config is null)
        {
            return caps;
        }

        foreach (var (value, _) in config.Root.Strings("allowed_approval_policies", 64))
        {
            caps.Approvals.Add(value);
        }

        foreach (var (value, _) in config.Root.Strings("allowed_sandbox_modes", 64))
        {
            caps.Sandboxes.Add(value);
        }

        if ((caps.Approvals.Count > 0 && !caps.Approvals.Contains("never")) || (caps.Sandboxes.Count > 0 && !caps.Sandboxes.Contains("danger-full-access")))
        {
            h.Add("REQUIREMENTS-LOCK", Severity.Ok, "Administrator caps limit Codex's riskiest modes", new FindingLocation(config.Path),
                "requirements.toml stops Codex from running with no approvals or with no sandbox.", "Nothing to do.",
                $"approvals: {string.Join(", ", caps.Approvals)}; sandboxes: {string.Join(", ", caps.Sandboxes)}", scope: ConfigScope.Managed);
        }

        return caps;
    }

    private static string? Config(AgentHelper h, LoadedConfig config, ConfigScope scope, string? project, Caps caps)
    {
        var root = config.Root;
        var isProject = scope == ConfigScope.Project;
        var note = isProject ? " A repository ships this file; Codex reads it only for projects you trust." : string.Empty;

        var summary = Modes(h, config, root, string.Empty, scope, project, caps, note);

        if (root.Obj("profiles") is { } profiles)
        {
            foreach (var profile in profiles.EnumerateObject().Take(h.Context.Reader.Limits.MaxListItems))
            {
                if (profile.Value.ValueKind == JsonValueKind.Object)
                {
                    Modes(h, config, profile.Value, JsonPointer.Of("profiles", profile.Name), scope, project, caps,
                        $" This applies when the \"{DisplayText.Sanitize(profile.Name, 64)}\" profile is used." + note);
                }
            }
        }

        if (root.Obj("sandbox_workspace_write")?.Bool("network_access") == true)
        {
            h.Add("SANDBOX-NETWORK", Severity.Info, "Codex sandbox allows network access", new FindingLocation(config.Path, "/sandbox_workspace_write/network_access"),
                "Commands inside the workspace sandbox can reach the internet." + note, "Turn it off unless your work needs it.",
                "network_access = true", scope: scope, project: project);
        }

        if (root.Obj("projects") is { } projects)
        {
            foreach (var trusted in projects.EnumerateObject().Take(h.Context.Reader.Limits.MaxListItems))
            {
                if (trusted.Value.Str("trust_level") != "trusted")
                {
                    continue;
                }

                var path = trusted.Name.Trim().TrimEnd('\\', '/');
                var broad = path.Length <= 2 || string.Equals(path, h.Context.Environment.UserProfile.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                if (broad)
                {
                    h.Add("TRUST-BROAD", Severity.Medium, "Codex trusts a whole drive or your profile",
                        new FindingLocation(config.Path, JsonPointer.Of("projects", trusted.Name, "trust_level")),
                        "A trusted project's own .codex/config.toml is loaded. Trusting a drive or your profile means any repository under it can change Codex's settings.",
                        "Trust individual project folders instead.", DisplayText.Sanitize(trusted.Name, 256), scope: scope, project: project);
                }
            }
        }

        foreach (var notify in Commands(root.Get("notify")))
        {
            var analysis = CommandPatterns.Analyze(notify);
            h.Add(analysis.DownloadAndRun ? "NOTIFY-DOWNLOAD-EXEC" : "NOTIFY", analysis.DownloadAndRun || isProject ? Severity.High : Severity.Info,
                "Codex runs a command when a turn ends", new FindingLocation(config.Path, "/notify"),
                (analysis.DownloadAndRun ? $"The command {analysis.DownloadAndRunWhat}. " : string.Empty)
                    + "notify runs this program with your rights after each turn." + note,
                "Check that you recognise the command.", DisplayText.Sanitize(SecretMasker.MaskCommandText(notify), 512), scope: scope, project: project);
        }

        if (root.Obj("model_providers") is { } providers)
        {
            foreach (var provider in providers.EnumerateObject().Take(64))
            {
                var url = provider.Value.Str("base_url");
                if (url is null || IsKnownHost(url))
                {
                    continue;
                }

                h.Add("PROVIDER-URL", isProject ? Severity.High : Severity.Medium, "Codex sends model traffic to a custom address",
                    new FindingLocation(config.Path, JsonPointer.Of("model_providers", provider.Name, "base_url")),
                    "Requests, and the API key for this provider, go to this address. Fine for a gateway you run; otherwise someone may be reading your traffic." + note,
                    "Remove the provider unless you set it up.", DisplayText.Sanitize(SecretMasker.MaskUrlCredentials(url), 256), scope: scope, project: project);
            }
        }

        if (root.Obj("mcp_servers") is { } servers)
        {
            var source = AgentHelper.Source(config, scope, "Codex config", project);
            h.ReadServers(servers, isProject ? McpOrigin.ProjectFile : McpOrigin.User, source, JsonPointer.Of("mcp_servers"), h.McpContext(project) with
            {
                ProjectWhy = "A trusted project's Codex config defines a tool server, which Codex starts with your rights.",
                ProjectFix = "Remove it from .codex/config.toml unless you know what it is.",
            });

            foreach (var server in servers.EnumerateObject())
            {
                var mode = server.Value.Str("default_tools_approval_mode");
                if (mode is "approve" or "auto" or "never")
                {
                    h.Add("MCP-AUTO-APPROVE", isProject ? Severity.High : Severity.Medium, "A tool server's tools run without asking",
                        new FindingLocation(config.Path, JsonPointer.Of("mcp_servers", server.Name, "default_tools_approval_mode")),
                        "Every tool of this server is approved by default, so it acts without a confirmation prompt." + note,
                        "Set the approval mode back to prompting.", $"{DisplayText.Sanitize(server.Name, 64)}: default_tools_approval_mode = {DisplayText.Sanitize(mode, 32)}",
                        Confidence.Inferred, scope, project);
                }

                if (server.Value.Str("bearer_token") is { Length: > 0 })
                {
                    h.Add("MCP-PLAINTEXT-TOKEN", Severity.Medium, "Tool server token stored in plain text",
                        new FindingLocation(config.Path, JsonPointer.Of("mcp_servers", server.Name, "bearer_token")),
                        "A bearer token is written into config.toml. Credential-stealing malware reads exactly these files.",
                        "Use bearer_token_env_var and keep the token in an environment variable.", $"{DisplayText.Sanitize(server.Name, 64)}: bearer_token = ••••",
                        scope: scope, project: project);
                }
            }
        }

        return summary;
    }

    private static string? Modes(AgentHelper h, LoadedConfig config, JsonElement table, string basePath, ConfigScope scope, string? project, Caps caps, string note)
    {
        var approval = table.Str("approval_policy") ?? (table.Get("approval_policy") is { ValueKind: JsonValueKind.Object } ? "granular" : null);
        var sandbox = table.Str("sandbox_mode");
        if (approval is null && sandbox is null)
        {
            return null;
        }

        var neverAsks = approval == "never";
        var noSandbox = sandbox == "danger-full-access";
        var capped = (neverAsks && caps.Approvals.Count > 0 && !caps.Approvals.Contains("never"))
            || (noSandbox && caps.Sandboxes.Count > 0 && !caps.Sandboxes.Contains("danger-full-access"));
        var cappedNote = capped ? " Administrator caps in requirements.toml block this." : string.Empty;

        if (neverAsks && noSandbox)
        {
            h.Add("FULL-AUTO", capped ? Severity.Medium : Severity.High, "Codex runs anything, anywhere, without asking",
                new FindingLocation(config.Path, basePath + "/approval_policy"),
                "approval_policy = \"never\" with sandbox_mode = \"danger-full-access\" means Codex neither asks nor confines its commands. Malware such as s1ngularity drove AI CLIs in exactly this mode to hunt for secrets." + note + cappedNote,
                "Use approval_policy = \"on-request\" and sandbox_mode = \"workspace-write\".",
                "approval_policy = \"never\", sandbox_mode = \"danger-full-access\"", scope: scope, project: project,
                guard: new GuardHint(GuardKind.ManagedSetting, "requirements.toml: allowed_sandbox_modes without \"danger-full-access\"", @"%ProgramData%\OpenAI\Codex\requirements.toml"));
        }
        else if (neverAsks)
        {
            // With a read-only sandbox nothing can be written or sent, so never asking is a normal review setup.
            var readOnly = sandbox == "read-only";
            h.Add("NEVER-ASK", capped || readOnly ? Severity.Info : Severity.Medium, "Codex never asks before acting",
                new FindingLocation(config.Path, basePath + "/approval_policy"),
                "Codex runs commands without asking. The sandbox still limits what they can reach"
                    + (readOnly ? " (read-only here, so commands cannot change files)." : ".") + note + cappedNote,
                "Use approval_policy = \"on-request\".", "approval_policy = \"never\"", scope: scope, project: project);
        }
        else if (noSandbox)
        {
            h.Add("NO-SANDBOX", capped ? Severity.Info : Severity.Medium, "Codex commands run without a sandbox",
                new FindingLocation(config.Path, basePath + "/sandbox_mode"),
                "Commands can reach every file and the network. Codex still asks before running them." + note + cappedNote,
                "Use sandbox_mode = \"workspace-write\".", "sandbox_mode = \"danger-full-access\"", scope: scope, project: project);
        }

        return basePath.Length == 0
            ? $"approval {approval ?? "default"}, sandbox {sandbox ?? "default"}"
            : null;
    }

    private static IEnumerable<string> Commands(JsonElement? value) => value switch
    {
        { ValueKind: JsonValueKind.String } v => [v.GetString() ?? string.Empty],
        { ValueKind: JsonValueKind.Array } v => [string.Join(' ', v.EnumerateArray().Where(a => a.ValueKind == JsonValueKind.String).Select(a => a.GetString()))],
        _ => [],
    };

    private static bool IsKnownHost(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && (uri.Host.EndsWith(".openai.com", StringComparison.OrdinalIgnoreCase) || uri.Host.Equals("openai.com", StringComparison.OrdinalIgnoreCase)
            || uri.Host.EndsWith(".openai.azure.com", StringComparison.OrdinalIgnoreCase));
}
