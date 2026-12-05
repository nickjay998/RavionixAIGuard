using System.Text;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Secrets;

/// <summary>
/// F13: whether a Claude Code deny rule stops its Read tool from opening a file, and the rule that would. Read rules
/// follow the gitignore syntax: <c>~/path</c> from the home folder, <c>//path</c> from the root of the file system,
/// and, on Windows, paths are matched in POSIX form (C:\Users\me becomes /c/Users/me).
/// https://code.claude.com/docs/en/permissions (Read and Edit rules). Rules relative to a project or the current
/// folder (<c>/path</c>, <c>./path</c>, <c>path</c>) depend on where Claude Code is started, so they are not
/// counted as blocking: the answer is never a guessed "blocked".
/// </summary>
public static class ClaudeReadRules
{
    /// <summary>The deny rule the one-click fix adds for <paramref name="path"/>: home-relative when it can be.</summary>
    public static string DenyRuleFor(string path, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(environment);
        var home = Path.TrimEndingDirectorySeparator(environment.UserProfile);
        var full = Path.TrimEndingDirectorySeparator(path);
        return full.StartsWith(home + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            ? $"Read(~/{full[(home.Length + 1)..].Replace('\\', '/')})"
            : $"Read(/{Posix(full)})";
    }

    /// <summary>The first deny rule that stops Claude Code's Read tool from opening <paramref name="path"/>, or null.</summary>
    public static PermissionRule? Blocking(IEnumerable<PermissionRule> rules, string path, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(environment);
        var target = Posix(path);
        return rules.FirstOrDefault(r => r.List == RuleList.Deny && Matches(r.Text, target, environment));
    }

    /// <summary>Whether one rule's text (<c>Read(~/.aws/**)</c>) covers a file, given in POSIX form.</summary>
    public static bool Matches(string rule, string posixTarget, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(environment);
        var text = rule.Trim();
        if (text == "Read")
        {
            return true;
        }

        if (!text.StartsWith("Read(", StringComparison.Ordinal) || !text.EndsWith(')'))
        {
            return false;
        }

        var pattern = text[5..^1].Trim();
        string anchored;
        if (pattern.StartsWith("~/", StringComparison.Ordinal))
        {
            anchored = Posix(environment.UserProfile).TrimEnd('/') + pattern[1..];
        }
        else if (pattern.StartsWith("//", StringComparison.Ordinal))
        {
            anchored = pattern[1..];
        }
        else
        {
            return pattern is "*" or "**";
        }

        if (anchored.EndsWith('/'))
        {
            anchored += "**";
        }

        // A rule naming a folder covers what is in it, as in gitignore.
        return Regex.IsMatch(posixTarget, "^" + Glob(anchored) + "(?:/.*)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
    }

    /// <summary>C:\Users\me\.aws → /c/Users/me/.aws.</summary>
    public static string Posix(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var slashed = path.Replace('\\', '/');
        return slashed.Length >= 2 && slashed[1] == ':' ? "/" + char.ToLowerInvariant(slashed[0]) + slashed[2..] : slashed;
    }

    private static string Glob(string pattern)
    {
        var regex = new StringBuilder();
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            if (c == '*' && i + 1 < pattern.Length && pattern[i + 1] == '*')
            {
                var slash = i + 2 < pattern.Length && pattern[i + 2] == '/';
                regex.Append(slash ? "(?:.*/)?" : ".*");
                i += slash ? 2 : 1;
            }
            else
            {
                regex.Append(c switch
                {
                    '*' => "[^/]*",
                    '?' => "[^/]",
                    _ => Regex.Escape(c.ToString()),
                });
            }
        }

        return regex.ToString();
    }
}
