using System.Globalization;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>A Claude Code version, compared numerically on major.minor.patch.</summary>
public sealed record ClaudeVersion(int Major, int Minor, int Patch) : IComparable<ClaudeVersion>
{
    /// <summary>From this version on, permissions.defaultMode = bypassPermissions in project or local settings is ignored.</summary>
    public static ClaudeVersion ProjectBypassIgnoredFrom { get; } = new(2, 1, 257);

    /// <summary>
    /// From this version on, a terminal or VS Code session with no defaultMode starts in auto mode on every plan,
    /// unless disableAutoMode is set (https://code.claude.com/docs/en/permission-modes, "Which mode a session
    /// starts in", checked 2026-10-10). Before it, the built-in start mode depends on the plan.
    /// </summary>
    public static ClaudeVersion AutoStartFrom { get; } = new(2, 1, 283);

    /// <summary>The Task tool was renamed Agent in this version; both names still work in rules.</summary>
    public static ClaudeVersion AgentToolRename { get; } = new(2, 1, 63);

    /// <summary>
    /// Parses "2.1.257", "v2.1.257", "2.1.257 (Claude Code)", "2.1.257-beta.1" or a four-part file
    /// version "2.1.257.0". Anything else is null.
    /// </summary>
    public static ClaudeVersion? TryParse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var span = text.Trim();
        if (span.StartsWith('v') || span.StartsWith('V'))
        {
            span = span[1..];
        }

        var end = 0;
        while (end < span.Length && (char.IsAsciiDigit(span[end]) || span[end] == '.'))
        {
            end++;
        }

        var parts = span[..end].Split('.', StringSplitOptions.None);
        if (parts.Length < 3 || parts.Length > 4)
        {
            return null;
        }

        if (!int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major)
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var minor)
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var patch))
        {
            return null;
        }

        return new ClaudeVersion(major, minor, patch);
    }

    public int CompareTo(ClaudeVersion? other)
    {
        if (other is null)
        {
            return 1;
        }

        var c = Major.CompareTo(other.Major);
        if (c != 0)
        {
            return c;
        }

        c = Minor.CompareTo(other.Minor);
        return c != 0 ? c : Patch.CompareTo(other.Patch);
    }

    public static bool operator <(ClaudeVersion left, ClaudeVersion right) => left.CompareTo(right) < 0;

    public static bool operator >(ClaudeVersion left, ClaudeVersion right) => left.CompareTo(right) > 0;

    public static bool operator <=(ClaudeVersion left, ClaudeVersion right) => left.CompareTo(right) <= 0;

    public static bool operator >=(ClaudeVersion left, ClaudeVersion right) => left.CompareTo(right) >= 0;

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}.{Patch}");
}
