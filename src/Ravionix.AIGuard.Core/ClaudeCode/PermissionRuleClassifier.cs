using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.ClaudeCode;

public enum RuleRisk
{
    /// <summary>Narrow or harmless: nothing to report.</summary>
    None = 0,

    /// <summary>Worth knowing: a whole MCP server pre-approved, a broad read.</summary>
    Notable = 1,

    /// <summary>Lets the agent edit anything, fetch anything, or delete without asking.</summary>
    Broad = 2,

    /// <summary>Any shell command, an interpreter, a downloader, or credential files, without asking.</summary>
    Dangerous = 3,
}

public sealed record RuleClassification(RuleRisk Risk, string Explanation)
{
    public static RuleClassification Harmless { get; } = new(RuleRisk.None, string.Empty);
}

/// <summary>
/// Judges an allow rule by what it lets the agent do without asking. Syntax from
/// https://code.claude.com/docs/en/permissions (checked 2026-10-08): Tool, Tool(specifier),
/// Bash(cmd *), Bash(cmd:*), Read(//abs), Read(~/home), WebFetch(domain:x), mcp__server[__tool].
/// Matching is on the rule text only; hook matchers and rule globs are never evaluated as patterns.
/// </summary>
public static class PermissionRuleClassifier
{
    /// <summary>Programs that can run arbitrary code or fetch it. Pre-approving any of them pre-approves everything.</summary>
    private static readonly HashSet<string> CodeRunners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "sh", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "wsl",
        "node", "deno", "bun", "python", "python3", "py", "ruby", "perl", "php", "lua",
        "npx", "bunx", "uvx", "pnpx", "pipx", "npm", "pnpm", "yarn", "pip", "pip3", "uv",
        "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "invoke-expression", "iex",
        "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "start-process",
        "eval", "exec", "xargs", "env", "sudo", "ssh", "scp", "nc", "ncat", "socat", "docker", "kubectl",
    };

    /// <summary>Second words that make a runner evaluate the text after them as code.</summary>
    private static readonly HashSet<string> EvalFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "-c", "-e", "-p", "--eval", "--print", "-command", "-c:", "/c", "/k", "-enc", "-encodedcommand", "-ec",
        "exec", "eval", "x", "dlx", "run-script-unsafe", "-m",
    };

    /// <summary>Programs whose job is moving data over the network.</summary>
    private static readonly HashSet<string> Downloaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "certutil", "bitsadmin", "scp", "nc", "ncat", "socat",
    };

    /// <summary>Second words that install arbitrary packages.</summary>
    private static readonly HashSet<string> InstallVerbs = new(StringComparer.OrdinalIgnoreCase)
    {
        "install", "i", "add", "global", "-g", "init", "create",
    };

    /// <summary>Runners that fetch a named package from a registry when it is not installed.</summary>
    private static readonly HashSet<string> PackageFetchers = new(StringComparer.OrdinalIgnoreCase)
    {
        "npx", "bunx", "pnpx", "uvx", "pipx",
    };

    /// <summary>Commands that destroy or publish without being general code runners.</summary>
    private static readonly HashSet<string> Destructive = new(StringComparer.OrdinalIgnoreCase)
    {
        "rm", "del", "erase", "rmdir", "rd", "remove-item", "format", "git push", "git reset", "git clean", "npm publish",
    };

    public static RuleClassification Classify(string rule)
    {
        var text = rule.Trim();
        var open = text.IndexOf('(', StringComparison.Ordinal);
        var tool = open < 0 ? text : text[..open];
        var specifier = open < 0 || !text.EndsWith(')') ? null : text[(open + 1)..^1].Trim();

        // Task was renamed Agent in v2.1.63; both still work.
        if (tool is "Agent" or "Task")
        {
            return RuleClassification.Harmless;
        }

        if (tool.StartsWith("mcp__", StringComparison.Ordinal))
        {
            var parts = tool.Split("__", StringSplitOptions.None);
            return parts.Length <= 2 || parts[^1] == "*"
                ? new RuleClassification(RuleRisk.Notable, "Every tool this tool server offers runs without asking.")
                : RuleClassification.Harmless;
        }

        switch (tool)
        {
            case "Bash" or "PowerShell":
                return ClassifyShell(tool, specifier);

            case "Edit" or "Write" or "MultiEdit" or "NotebookEdit":
                if (specifier is null or "*" or "**" or "//**" or "/**" or "~/**")
                {
                    return new RuleClassification(RuleRisk.Broad, "The agent can change any file it can reach without asking.");
                }

                return IsCredentialPath(specifier)
                    ? new RuleClassification(RuleRisk.Dangerous, "The agent can change credential or key files without asking.")
                    : RuleClassification.Harmless;

            case "Read" or "Grep" or "Glob":
                if (specifier is not null && IsCredentialPath(specifier))
                {
                    return new RuleClassification(RuleRisk.Dangerous, "The agent can read credential or key files without asking.");
                }

                return specifier is "//**" or "~/**"
                    ? new RuleClassification(RuleRisk.Notable, "The agent can read every file on the drive or in your profile without asking.")
                    : RuleClassification.Harmless;

            case "WebFetch" or "WebSearch":
                if (tool == "WebFetch" && (specifier is null or "*" or "domain:*"))
                {
                    return new RuleClassification(RuleRisk.Broad, "The agent can send requests to any website without asking, which is a way to send data out.");
                }

                return RuleClassification.Harmless;

            default:
                return RuleClassification.Harmless;
        }
    }

    private static RuleClassification ClassifyShell(string tool, string? specifier)
    {
        if (specifier is null || specifier is "*" or ":*" or "")
        {
            return new RuleClassification(RuleRisk.Dangerous, $"Any {tool} command runs without asking. That is the same as giving the agent your keyboard.");
        }

        // "npm run *", "git:*", "curl *": the leading words are the command being pre-approved.
        var command = specifier.EndsWith(":*", StringComparison.Ordinal) ? specifier[..^2] : specifier;
        command = command.TrimEnd('*').Trim();
        var first = command.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        var firstName = Path.GetFileName(first.Trim('"', '\''));
        var wildcard = specifier.Contains('*', StringComparison.Ordinal);

        if (first == "*" || firstName.Length == 0)
        {
            return new RuleClassification(RuleRisk.Dangerous, $"Any {tool} command runs without asking.");
        }

        var words = command.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var twoWords = string.Join(' ', words.Take(2));

        // An exact command, with no wildcard, is fully spelled out: it pre-approves only itself.
        if (!wildcard)
        {
            var exact = CommandPatterns.Analyze(command);
            if (exact.DownloadAndRun)
            {
                return new RuleClassification(RuleRisk.Dangerous, $"This pre-approved command {exact.DownloadAndRunWhat}.");
            }

            return IsCredentialPath(command)
                ? new RuleClassification(RuleRisk.Dangerous, "This command touches credential or key files and runs without asking.")
                : RuleClassification.Harmless;
        }

        var baseName = Path.GetFileNameWithoutExtension(firstName);
        if (CodeRunners.Contains(firstName) || CodeRunners.Contains(baseName))
        {
            // "python:*", "powershell *": the runner itself with any arguments.
            if (words.Length == 1)
            {
                return new RuleClassification(RuleRisk.Dangerous, $"\"{firstName}\" with any arguments can run any code, so this pre-approves everything.");
            }

            // Downloaders with any wildcard can fetch or send anything anywhere, whatever comes first.
            if (Downloaders.Contains(baseName))
            {
                return new RuleClassification(RuleRisk.Dangerous, $"\"{firstName}\" with open-ended arguments can download code or send data to any address.");
            }

            var second = words[1].Trim('"', '\'');

            // "python -c *", "sh -c *", "powershell -Command *", "xargs sh -c ...": evaluates whatever follows.
            if (EvalFlags.Contains(second) || (CodeRunners.Contains(Path.GetFileNameWithoutExtension(second)) && !PackageFetchers.Contains(baseName)))
            {
                return new RuleClassification(RuleRisk.Dangerous, $"\"{twoWords}\" runs whatever code follows it, so this pre-approves any code.");
            }

            // "npm install *", "pip install *": any package, and its install scripts.
            if (InstallVerbs.Contains(second))
            {
                return new RuleClassification(RuleRisk.Broad, $"\"{twoWords}\" with any arguments can install any package, and installing runs the package's own scripts.");
            }

            // "npx tsc:*": one named tool, fetched from the registry if it is not installed.
            if (PackageFetchers.Contains(baseName))
            {
                return new RuleClassification(RuleRisk.Notable, $"\"{twoWords}\" runs one named package with any arguments; npx-style runners download it if it is missing.");
            }

            // "npm run *", "xargs grep:*", "git log *": one subcommand of a runner.
            return RuleClassification.Harmless;
        }

        if (wildcard && (Destructive.Contains(firstName) || Destructive.Contains(twoWords)))
        {
            return new RuleClassification(RuleRisk.Broad, $"\"{twoWords}\" with any arguments can delete or publish without asking.");
        }

        if (IsCredentialPath(command))
        {
            return new RuleClassification(RuleRisk.Dangerous, "This command touches credential or key files and runs without asking.");
        }

        return RuleClassification.Harmless;
    }

    private static bool IsCredentialPath(string text) => CommandPatterns.Analyze(text).TouchesCredentials;

    /// <summary>The scanner's severity for an allow rule of this risk.</summary>
    public static Severity SeverityOf(RuleRisk risk) => risk switch
    {
        RuleRisk.Dangerous => Severity.High,
        RuleRisk.Broad => Severity.Medium,
        RuleRisk.Notable => Severity.Info,
        _ => Severity.Ok,
    };
}
