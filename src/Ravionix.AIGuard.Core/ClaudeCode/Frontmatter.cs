using System.Text;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>
/// Reads the YAML frontmatter of a skill or sub-agent file, deliberately as a tiny subset of YAML:
/// top-level <c>key: value</c> lines, inline <c>[a, b]</c> lists and <c>- item</c> lists. No YAML
/// library is used, so there are no tags, anchors, aliases or type construction for a hostile file to
/// abuse. Nested keys are recorded as present without being interpreted.
/// </summary>
public static class Frontmatter
{
    public static IReadOnlyDictionary<string, string> Parse(ReadOnlySpan<byte> utf8, int maxKeys = 64)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false).GetString(utf8);
        }
        catch (ArgumentException)
        {
            return result;
        }

        text = text.TrimStart('﻿');
        using var lines = new StringReader(text);

        if (lines.ReadLine()?.TrimEnd() != "---")
        {
            return result;
        }

        string? listKey = null;
        var list = new List<string>();

        while (lines.ReadLine() is { } line)
        {
            if (line.TrimEnd() is "---" or "...")
            {
                break;
            }

            if (listKey is not null && line.TrimStart().StartsWith("- ", StringComparison.Ordinal) && line.StartsWith(' '))
            {
                list.Add(Unquote(line.TrimStart()[2..]));
                continue;
            }

            if (listKey is not null)
            {
                result[listKey] = string.Join(", ", list);
                listKey = null;
                list.Clear();
            }

            if (line.Length == 0 || char.IsWhiteSpace(line[0]) || line.StartsWith('#'))
            {
                // Nested or comment: ignored on purpose.
                continue;
            }

            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0)
            {
                continue;
            }

            var key = DisplayText.Sanitize(line[..colon].Trim(), 64);
            var value = line[(colon + 1)..].Trim();

            if (result.Count >= maxKeys)
            {
                break;
            }

            if (value.Length == 0)
            {
                // Either a block list follows or a nested map; record presence either way.
                listKey = key;
                result[key] = string.Empty;
                continue;
            }

            if (value.StartsWith('[') && value.EndsWith(']'))
            {
                value = string.Join(", ", value[1..^1].Split(',').Select(v => Unquote(v.Trim())).Where(v => v.Length > 0));
            }
            else
            {
                value = Unquote(value);
            }

            result[key] = DisplayText.Sanitize(value, 512);
        }

        if (listKey is not null && list.Count > 0)
        {
            result[listKey] = DisplayText.Sanitize(string.Join(", ", list), 512);
        }

        return result;
    }

    private static string Unquote(string value) =>
        value.Length >= 2 && ((value[0] == '"' && value[^1] == '"') || (value[0] == '\'' && value[^1] == '\''))
            ? value[1..^1]
            : value;
}
