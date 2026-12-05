using System.Globalization;
using System.Text;

namespace Ravionix.AIGuard.Core.Findings;

/// <summary>
/// Makes text from a scanned file safe to show. Control characters, bidirectional overrides,
/// zero-width characters and Unicode tag characters are shown as visible escapes instead of being
/// rendered, so a hostile file cannot reorder, hide or inject anything into a report or a terminal.
/// </summary>
public static class DisplayText
{
    public const int DefaultMaxLength = 512;

    public static string Sanitize(string? text, int maxLength = DefaultMaxLength)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(Math.Min(text.Length, maxLength) + 16);
        var truncated = false;

        for (var i = 0; i < text.Length; i++)
        {
            if (builder.Length >= maxLength)
            {
                truncated = true;
                break;
            }

            var c = text[i];

            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                var codePoint = char.ConvertToUtf32(c, text[i + 1]);
                if (IsInvisible(codePoint))
                {
                    builder.Append(CultureInfo.InvariantCulture, $"\\U{codePoint:X8}");
                }
                else
                {
                    builder.Append(c).Append(text[i + 1]);
                }

                i++;
                continue;
            }

            if (char.IsSurrogate(c) || IsInvisible(c))
            {
                builder.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:X4}");
                continue;
            }

            builder.Append(c);
        }

        if (truncated)
        {
            builder.Append('…');
        }

        return builder.ToString();
    }

    /// <summary>True when the text holds characters a reader would not see, which is itself suspicious.</summary>
    public static bool ContainsInvisible(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                if (IsInvisible(char.ConvertToUtf32(c, text[i + 1])))
                {
                    return true;
                }

                i++;
                continue;
            }

            if (c is not ('\t' or '\n' or '\r') && IsInvisible(c))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsInvisible(int codePoint) =>
        codePoint < 0x20
        || codePoint is >= 0x7F and <= 0x9F
        || codePoint is 0x200B or 0x200C or 0x200D or 0x2060 or 0xFEFF or 0x00AD
        || codePoint is >= 0x202A and <= 0x202E
        || codePoint is >= 0x2066 and <= 0x2069
        || codePoint is 0x200E or 0x200F or 0x061C
        || codePoint is >= 0xE0000 and <= 0xE007F;
}
