using System.Text;

namespace Ravionix.AIGuard.Core.Reporting;

/// <summary>
/// Saved reports write the user's own folder as %USERPROFILE% (F8 step 2, agreed with the reviewer), so a
/// report passed on does not carry the user name. Every path in the report is covered, old and new: install
/// paths, evidence, finding locations, sources and text that quotes a path. The plain form, the JSON-escaped
/// form and the forward-slash form are all replaced, and only where the folder ends (so C:\Users\ann does not
/// touch C:\Users\anna). Project folders on other drives stay as they are. The window keeps full paths.
/// </summary>
public static class ExportPaths
{
    public const string Token = "%USERPROFILE%";

    public static string Rewrite(string text, string userProfile)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(userProfile);

        var home = Path.TrimEndingDirectorySeparator(userProfile);
        if (home.Length < 3 || !Path.IsPathFullyQualified(home))
        {
            return text;
        }

        foreach (var form in new[] { home.Replace("\\", "\\\\", StringComparison.Ordinal), home, home.Replace('\\', '/') }.Distinct(StringComparer.Ordinal))
        {
            text = Replace(text, form);
        }

        return text;
    }

    /// <summary>Copies a buffered JSON report to <paramref name="output"/> with the user folder rewritten.</summary>
    internal static void Write(Stream output, MemoryStream buffer, string userProfile)
    {
        var text = Rewrite(Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length), userProfile);
        var bytes = Encoding.UTF8.GetBytes(text);
        output.Write(bytes, 0, bytes.Length);
    }

    private static string Replace(string text, string home)
    {
        var builder = new StringBuilder(text.Length);
        var at = 0;
        while (true)
        {
            var found = text.IndexOf(home, at, StringComparison.OrdinalIgnoreCase);
            if (found < 0)
            {
                builder.Append(text, at, text.Length - at);
                return builder.ToString();
            }

            var end = found + home.Length;
            var ends = end == text.Length || !(char.IsLetterOrDigit(text[end]) || text[end] is '-' or '_' or '.');
            builder.Append(text, at, found - at).Append(ends ? Token : text.AsSpan(found, home.Length));
            at = end;
        }
    }
}
