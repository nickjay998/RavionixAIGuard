using System.Text;
using System.Text.RegularExpressions;

namespace Ravionix.AIGuard.Core.Findings;

/// <summary>
/// Masks secrets before they can reach a finding, a log or a report (promise 2).
/// <para>
/// M1 masks by position, not by detection: every environment value and header value is masked
/// whether or not it looks like a key, and command lines have the token after a credential flag and
/// anything with a known key prefix masked. Pattern-based detection with entropy is M3.
/// </para>
/// <para>
/// Display form is provider prefix + "…" + last four. Short values show less, and very short ones
/// show nothing, because the last four of an eight-character password is half of it.
/// </para>
/// </summary>
public static partial class SecretMasker
{
    private const string Ellipsis = "…";

    /// <summary>Known key prefixes, longest first so the most specific one is shown.</summary>
    private static readonly string[] KnownPrefixes =
    [
        "sk-ant-api03-", "sk-ant-admin01-", "sk-ant-oat01-", "sk-ant-ort01-", "sk-ant-",
        "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-",
        "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
        "glpat-", "xoxb-", "xoxp-", "xoxa-", "xapp-",
        "AIza", "AKIA", "ASIA", "hf_", "npm_", "pypi-", "r8_", "gsk_", "pplx-",
    ];

    /// <summary>Flags whose next argument is a credential.</summary>
    private static readonly HashSet<string> CredentialFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--token", "--api-key", "--apikey", "--api_key", "--key", "--secret", "--password", "--pass",
        "--pwd", "--auth", "--authorization", "--access-token", "--client-secret", "--bearer", "-p",
    };

    /// <summary>Environment variable names whose values are not secret and are themselves the finding.</summary>
    private static readonly HashSet<string> ShowableEnvNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_OPTIONS", "CLAUDE_CODE_GIT_BASH_PATH",
        "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "DISABLE_TELEMETRY", "NODE_ENV",
    };

    /// <summary>Masks a value known or assumed to be secret.</summary>
    public static string Mask(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (value.Length <= 8)
        {
            return "•••• (short value hidden)";
        }

        var last4 = value[^4..];

        foreach (var prefix in KnownPrefixes)
        {
            if (value.Length > prefix.Length + 8 && value.StartsWith(prefix, StringComparison.Ordinal))
            {
                return DisplayText.Sanitize(prefix) + Ellipsis + DisplayText.Sanitize(last4);
            }
        }

        if (value.Length <= 12)
        {
            return "••••";
        }

        return "••••" + DisplayText.Sanitize(last4);
    }

    /// <summary>
    /// Masks an environment value. A pure <c>${VAR}</c> reference holds no secret and is shown; a few
    /// non-secret names whose value is the point (a base URL, a proxy) are shown with URL credentials
    /// masked. Everything else is masked.
    /// </summary>
    public static string MaskEnvValue(string name, string? value)
    {
        if (value is null)
        {
            return string.Empty;
        }

        if (IsPureVariableReference(value))
        {
            return DisplayText.Sanitize(value);
        }

        if (ShowableEnvNames.Contains(name))
        {
            return DisplayText.Sanitize(MaskUrlCredentials(value));
        }

        return Mask(value);
    }

    /// <summary>True for the few non-secret variable names whose value is shown because it is the finding.</summary>
    public static bool IsShowableEnvName(string name) => ShowableEnvNames.Contains(name);

    /// <summary>True when the value is exactly one <c>${VAR}</c> or <c>${VAR:-default}</c> with no literal default.</summary>
    public static bool IsPureVariableReference(string value) => PureReference().IsMatch(value);

    /// <summary>
    /// Masks user:password@, every query-string value, and (F22b, found by fuzzing) a path or fragment segment that
    /// starts with a known key prefix and is long enough to be a key.
    /// </summary>
    public static string MaskUrlCredentials(string url)
    {
        if (string.IsNullOrEmpty(url))
        {
            return string.Empty;
        }

        var masked = UrlUserInfo().Replace(url, m => m.Groups["scheme"].Value + "••••@");
        masked = QueryValue().Replace(masked, m => m.Groups["key"].Value + "=••••");
        return PathKey().Replace(masked, m => m.Groups["lead"].Value + Mask(m.Groups["key"].Value));
    }

    /// <summary>
    /// Masks a command line given as separate arguments: the value after a credential flag, the value
    /// part of <c>--flag=value</c> credential pairs, anything with a known key prefix, and URL
    /// credentials.
    /// </summary>
    public static IReadOnlyList<string> MaskArguments(IEnumerable<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);

        var result = new List<string>();
        var maskNext = false;

        foreach (var argument in arguments)
        {
            if (maskNext)
            {
                result.Add(Mask(argument));
                maskNext = false;
                continue;
            }

            var equals = argument.IndexOf('=', StringComparison.Ordinal);
            if (argument.StartsWith('-') && equals > 0 && CredentialFlags.Contains(argument[..equals]))
            {
                result.Add(argument[..(equals + 1)] + Mask(argument[(equals + 1)..]));
                continue;
            }

            if (CredentialFlags.Contains(argument))
            {
                result.Add(argument);
                maskNext = true;
                continue;
            }

            result.Add(MaskToken(argument));
        }

        return result;
    }

    /// <summary>Masks a free-text command string token by token, keeping the separators.</summary>
    public static string MaskCommandText(string? command)
    {
        if (string.IsNullOrEmpty(command))
        {
            return string.Empty;
        }

        var tokens = Whitespace().Split(command);
        var masked = MaskArguments(tokens);
        var builder = new StringBuilder(command.Length);

        for (var i = 0; i < masked.Count; i++)
        {
            if (i > 0)
            {
                builder.Append(' ');
            }

            builder.Append(masked[i]);
        }

        // Header-style secrets inside a command: "Authorization: Bearer xyz", "x-api-key: xyz".
        return BearerToken().Replace(builder.ToString(), m => m.Groups["head"].Value + "••••");
    }

    private static string MaskToken(string token)
    {
        if (token.Contains("://", StringComparison.Ordinal))
        {
            return MaskUrlCredentials(token);
        }

        foreach (var prefix in KnownPrefixes)
        {
            var at = token.IndexOf(prefix, StringComparison.Ordinal);
            if (at >= 0 && token.Length - at > prefix.Length + 8)
            {
                return token[..at] + Mask(token[at..]);
            }
        }

        return token;
    }

    [GeneratedRegex(@"^\$\{[A-Za-z_][A-Za-z0-9_]*(:-)?\}$|^\$\{[A-Za-z_][A-Za-z0-9_]*\}$", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex PureReference();

    /// <summary>user:password@ after a scheme, or after a bare "//" when the scheme is missing (F22b, found by fuzzing).</summary>
    [GeneratedRegex(@"(?<scheme>(?:[A-Za-z][A-Za-z0-9+.\-]*:)?//)[^/@\s]+@", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex UrlUserInfo();

    [GeneratedRegex(@"(?<key>[?&][^=&#\s]+)=[^&#\s]*", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex QueryValue();

    /// <summary>A URL segment after '/', '#' or ';' that starts with a known key prefix and has 16 or more key characters after it.</summary>
    [GeneratedRegex(@"(?<lead>[/#;])(?<key>(?:sk-|github_pat_|gh[pousr]_|glpat-|xox[abp]-|xapp-|AIza|AKIA|ASIA|hf_|npm_|pypi-|r8_|gsk_|pplx-)[A-Za-z0-9_\-]{16,})", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex PathKey();

    [GeneratedRegex(@"\s+", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Whitespace();

    [GeneratedRegex(@"(?<head>(?i:authorization:\s*(bearer|basic|token)\s+|x-api-key:\s*|api-key:\s*))[^\s""']+", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex BearerToken();
}
