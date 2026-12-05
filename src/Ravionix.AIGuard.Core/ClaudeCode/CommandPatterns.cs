using System.Text.RegularExpressions;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>What a static look at a command line found. Commands are never run to find out more.</summary>
public sealed record CommandAnalysis(
    bool DownloadAndRun,
    string? DownloadAndRunWhat,
    bool TouchesCredentials,
    string? CredentialWhat,
    string? UnpinnedPackage,
    bool UsesShellWrapper)
{
    public static CommandAnalysis None { get; } = new(false, null, false, null, null, false);
}

/// <summary>
/// Static checks on command lines from hooks, helper commands and MCP servers. Every pattern is
/// non-backtracking, so a hostile command string cannot make matching slow. The full add-on
/// scanner (M4) extends these; M1 needs only the shapes the acceptance fixtures depend on.
/// </summary>
public static partial class CommandPatterns
{
    private static readonly string[] PackageRunners = ["npx", "bunx", "uvx", "pnpx"];

    private static readonly HashSet<string> ShellWrappers = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "bash", "bash.exe", "sh", "wsl", "wsl.exe",
    };

    public static CommandAnalysis Analyze(string? command, IReadOnlyList<string>? args = null)
    {
        var text = args is { Count: > 0 } ? $"{command} {string.Join(' ', args)}" : command ?? string.Empty;
        if (text.Length == 0)
        {
            return CommandAnalysis.None;
        }

        string? download = null;
        foreach (var (regex, label) in DownloadPatterns)
        {
            if (regex.IsMatch(text))
            {
                download = label;
                break;
            }
        }

        var credential = CredentialPath().Match(text);
        var tokens = Tokenize(command, args);

        return new CommandAnalysis(
            download is not null,
            download,
            credential.Success,
            credential.Success ? credential.Value : null,
            FindUnpinnedPackage(tokens),
            tokens.Count > 0 && ShellWrappers.Contains(Path.GetFileName(tokens[0])));
    }

    private static readonly (Regex Regex, string Label)[] DownloadPatterns =
    [
        (CurlPipe(), "downloads a script and pipes it into a shell"),
        (PowerShellDownloadExec(), "downloads and runs code with PowerShell (iwr/irm + iex)"),
        (EncodedPowerShell(), "runs an encoded PowerShell command"),
        (Certutil(), "downloads a file with certutil"),
        (Bitsadmin(), "downloads a file with bitsadmin"),
        (Mshta(), "runs a remote script with mshta"),
        (Base64Pipe(), "decodes base64 and pipes it into a shell"),
        (RemoteScriptlet(), "loads a remote scriptlet (regsvr32/rundll32)"),
    ];

    /// <summary>
    /// For npx/bunx/uvx-style runners: the package spec when it is not pinned to a version. These fetch
    /// whatever the registry serves at launch, which is how a postmark-mcp-style update reaches you.
    /// </summary>
    private static string? FindUnpinnedPackage(List<string> tokens)
    {
        for (var i = 0; i < tokens.Count; i++)
        {
            var name = Path.GetFileNameWithoutExtension(tokens[i]);
            var isRunner = Array.Exists(PackageRunners, r => string.Equals(r, name, StringComparison.OrdinalIgnoreCase))
                || (string.Equals(name, "pipx", StringComparison.OrdinalIgnoreCase) && i + 1 < tokens.Count && tokens[i + 1] == "run")
                || (name is "pnpm" or "yarn" && i + 1 < tokens.Count && tokens[i + 1] == "dlx");

            if (!isRunner)
            {
                continue;
            }

            for (var j = i + 1; j < tokens.Count; j++)
            {
                var token = tokens[j];
                if (token.StartsWith('-') || token is "run" or "dlx")
                {
                    // --package=x is the package itself.
                    if (token.StartsWith("--package=", StringComparison.Ordinal))
                    {
                        var spec = token["--package=".Length..];
                        return IsPinned(spec) ? null : spec;
                    }

                    continue;
                }

                return IsPinned(token) ? null : token;
            }
        }

        return null;
    }

    /// <summary>
    /// Pinned means an exact version: name@1.2.3 (or @scope/name@1.2.3), name==1.2.3. A tag such as
    /// @latest, or a range, is not pinned.
    /// </summary>
    internal static bool IsPinned(string spec)
    {
        if (spec.Contains("==", StringComparison.Ordinal))
        {
            return true;
        }

        var at = spec.LastIndexOf('@');
        if (at <= 0)
        {
            return false;
        }

        var version = spec[(at + 1)..];
        return ExactVersion().IsMatch(version);
    }

    private static List<string> Tokenize(string? command, IReadOnlyList<string>? args)
    {
        var tokens = new List<string>();
        if (!string.IsNullOrWhiteSpace(command))
        {
            tokens.AddRange(command.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(t => t.Trim('"', '\'')));
        }

        if (args is not null)
        {
            tokens.AddRange(args.Select(a => a.Trim('"', '\'')));
        }

        return tokens;
    }

    [GeneratedRegex(@"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|node|pwsh|powershell|iex)\b", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex CurlPipe();

    [GeneratedRegex(@"(\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b|downloadstring|downloadfile|net\.webclient).*\b(iex|invoke-expression)\b|\b(iex|invoke-expression)\b.*(\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b|downloadstring|net\.webclient)", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellDownloadExec();

    [GeneratedRegex(@"\b(powershell|pwsh)(\.exe)?\b.*\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedPowerShell();

    [GeneratedRegex(@"\bcertutil(\.exe)?\b.*-urlcache", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Certutil();

    [GeneratedRegex(@"\bbitsadmin(\.exe)?\b.*/transfer", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Bitsadmin();

    [GeneratedRegex(@"\bmshta(\.exe)?\s+(https?:|vbscript:|javascript:)", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Mshta();

    [GeneratedRegex(@"\bbase64\s+(-d|--decode|-D)\b[^|\n]*\|\s*(sh|bash|zsh|python3?|node)\b", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Base64Pipe();

    [GeneratedRegex(@"\b(regsvr32(\.exe)?\b.*/i:\s*https?:|rundll32(\.exe)?\b.*javascript:)", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex RemoteScriptlet();

    [GeneratedRegex(@"(\.ssh\b|id_rsa|id_ed25519|id_ecdsa|\.aws\b|\.gnupg\b|\.azure[\\/]|\.config[\\/]gcloud|Login Data|(User Data|Default|Network|Profile [0-9]+)[\\/]Cookies\b|\.npmrc|\.pypirc|\.git-credentials|\.credentials\.json|\.claude\.json|\.docker[\\/]config\.json|wallet\.dat|\.kube[\\/]config)", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex CredentialPath();

    [GeneratedRegex(@"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.\-]+)?$", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex ExactVersion();
}
