using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Ravionix.AIGuard.Core.Formats;

/// <summary>
/// Reads the YAML subset agent configs use (Continue's config.yaml): block mappings and sequences,
/// plain and quoted scalars, flow lists and maps, and literal/folded block scalars, into a JSON tree.
/// <para>
/// Deliberately not a full YAML implementation: anchors, aliases and tags are kept as plain text and
/// never expanded or acted on, so there is no billion-laughs expansion and no type construction.
/// Nesting is capped, only the first document is read, and errors carry a line number, never content.
/// </para>
/// </summary>
public sealed class YamlReader
{
    private readonly List<(int Indent, string Text, int Line)> _lines = [];
    private readonly int _maxDepth;
    private int _index;

    private YamlReader(string text, int maxDepth)
    {
        _maxDepth = maxDepth;
        var number = 0;
        var started = false;

        foreach (var raw in text.TrimStart('﻿').Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            number++;
            if (raw.Contains('\t', StringComparison.Ordinal) && raw.TrimStart(' ').StartsWith('\t'))
            {
                throw new ConfigFormatException($"Tabs are not allowed for indentation (line {number}).");
            }

            var trimmed = raw.TrimEnd();
            var content = trimmed.TrimStart(' ');
            if (content.Length == 0 || content.StartsWith('#'))
            {
                // Blank lines are kept only inside block scalars; record them as empty.
                _lines.Add((-1, string.Empty, number));
                continue;
            }

            if (content is "---" || content.StartsWith("--- ", StringComparison.Ordinal))
            {
                if (started)
                {
                    break; // Only the first document.
                }

                continue;
            }

            if (content is "...")
            {
                break;
            }

            started = true;
            _lines.Add((trimmed.Length - content.Length, content, number));
        }
    }

    public static JsonNode? Parse(string text, int maxDepth = 32)
    {
        ArgumentNullException.ThrowIfNull(text);
        var reader = new YamlReader(text, maxDepth);
        reader.SkipBlank();
        if (reader._index >= reader._lines.Count)
        {
            return null;
        }

        return reader.ParseBlock(reader._lines[reader._index].Indent, depth: 1);
    }

    private JsonNode? ParseBlock(int indent, int depth)
    {
        if (depth > _maxDepth)
        {
            throw Fail("Nested too deeply");
        }

        SkipBlank();
        if (_index >= _lines.Count)
        {
            return null;
        }

        var line = _lines[_index];
        return IsSequenceItem(line.Text) ? ParseSequence(line.Indent, depth) : ParseMapping(line.Indent, depth);
    }

    private JsonArray ParseSequence(int indent, int depth)
    {
        var array = new JsonArray();
        while (true)
        {
            SkipBlank();
            if (_index >= _lines.Count)
            {
                return array;
            }

            var line = _lines[_index];
            if (line.Indent != indent || !IsSequenceItem(line.Text))
            {
                if (line.Indent > indent)
                {
                    throw Fail("Unexpected indentation", line.Line);
                }

                return array;
            }

            var rest = line.Text.Length > 1 ? line.Text[2..].TrimStart() : string.Empty;
            if (rest.Length == 0)
            {
                _index++;
                SkipBlank();
                array.Add(_index < _lines.Count && _lines[_index].Indent > indent ? ParseBlock(_lines[_index].Indent, depth + 1) : null);
                continue;
            }

            if (IsSequenceItem(rest) || FindMappingColon(rest) >= 0)
            {
                // "- key: value": a mapping (or nested list) that starts on the dash line. Re-read the
                // line at the column where its content starts.
                var column = indent + (line.Text.Length - rest.Length);
                _lines[_index] = (column, rest, line.Line);
                array.Add(ParseBlock(column, depth + 1));
                continue;
            }

            _index++;
            array.Add(Scalar(StripComment(rest), line.Line, depth));
        }
    }

    private JsonObject ParseMapping(int indent, int depth)
    {
        var map = new JsonObject();
        while (true)
        {
            SkipBlank();
            if (_index >= _lines.Count)
            {
                return map;
            }

            var line = _lines[_index];
            if (line.Indent < indent || (line.Indent == indent && IsSequenceItem(line.Text)))
            {
                return map;
            }

            if (line.Indent > indent)
            {
                throw Fail("Unexpected indentation", line.Line);
            }

            var colon = FindMappingColon(line.Text);
            if (colon < 0)
            {
                throw Fail("Expected 'key: value'", line.Line);
            }

            var key = Unquote(line.Text[..colon].Trim(), line.Line);
            var value = StripComment(line.Text[(colon + 1)..].Trim());
            _index++;

            if (map.ContainsKey(key))
            {
                throw Fail("A key is defined twice", line.Line);
            }

            if (value.Length == 0)
            {
                SkipBlank();
                if (_index < _lines.Count && (_lines[_index].Indent > indent || (_lines[_index].Indent == indent && IsSequenceItem(_lines[_index].Text))))
                {
                    map[key] = ParseBlock(_lines[_index].Indent, depth + 1);
                }
                else
                {
                    map[key] = null;
                }

                continue;
            }

            if (value[0] is '|' or '>')
            {
                map[key] = JsonValue.Create(BlockScalar(indent, folded: value[0] == '>'));
                continue;
            }

            map[key] = Scalar(value, line.Line, depth);
        }
    }

    private string BlockScalar(int parentIndent, bool folded)
    {
        var parts = new List<string>();
        while (_index < _lines.Count && (_lines[_index].Indent > parentIndent || _lines[_index].Indent == -1))
        {
            parts.Add(_lines[_index].Text);
            _index++;
        }

        while (parts.Count > 0 && parts[^1].Length == 0)
        {
            parts.RemoveAt(parts.Count - 1);
        }

        return string.Join(folded ? " " : "\n", parts);
    }

    private JsonNode? Scalar(string text, int line, int depth)
    {
        if (depth > _maxDepth)
        {
            throw Fail("Nested too deeply", line);
        }

        if (text.StartsWith('[') || text.StartsWith('{'))
        {
            var position = 0;
            var node = Flow(text, ref position, line, depth);
            if (text[position..].Trim().Length > 0)
            {
                throw Fail("Unexpected text after a list or map", line);
            }

            return node;
        }

        if (text.StartsWith('"') || text.StartsWith('\''))
        {
            return JsonValue.Create(Unquote(text, line));
        }

        return text switch
        {
            "true" or "True" or "TRUE" => JsonValue.Create(true),
            "false" or "False" or "FALSE" => JsonValue.Create(false),
            "null" or "Null" or "NULL" or "~" => null,
            _ when long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) => JsonValue.Create(n),
            _ => JsonValue.Create(text),
        };
    }

    private JsonNode? Flow(string text, ref int position, int line, int depth)
    {
        if (depth > _maxDepth)
        {
            throw Fail("Nested too deeply", line);
        }

        SkipSpaces(text, ref position);
        if (position >= text.Length)
        {
            throw Fail("A list or map is not closed", line);
        }

        var open = text[position];
        if (open is '[' or '{')
        {
            position++;
            var close = open == '[' ? ']' : '}';
            JsonNode container = open == '[' ? new JsonArray() : new JsonObject();

            while (true)
            {
                SkipSpaces(text, ref position);
                if (position >= text.Length)
                {
                    throw Fail("A list or map is not closed", line);
                }

                if (text[position] == close)
                {
                    position++;
                    return container;
                }

                var before = position;
                if (container is JsonArray array)
                {
                    array.Add(Flow(text, ref position, line, depth + 1));
                }
                else
                {
                    var key = FlowToken(text, ref position, stopAtColon: true, line);
                    SkipSpaces(text, ref position);
                    if (position >= text.Length || text[position] != ':')
                    {
                        throw Fail("Expected ':' in a map", line);
                    }

                    position++;
                    ((JsonObject)container)[Unquote(key, line)] = Flow(text, ref position, line, depth + 1);
                }

                SkipSpaces(text, ref position);
                if (position < text.Length && text[position] == ',')
                {
                    position++;
                }
                else if (position == before)
                {
                    // A stray closing bracket of the other kind ("[a, }") yields an empty item without
                    // moving on; without this the loop added items forever (fuzzing hang, M7a).
                    throw Fail("Unexpected character in a list or map", line);
                }
            }
        }

        var token = FlowToken(text, ref position, stopAtColon: false, line);
        return token.StartsWith('"') || token.StartsWith('\'') ? JsonValue.Create(Unquote(token, line)) : Scalar(token, line, depth);
    }

    private string FlowToken(string text, ref int position, bool stopAtColon, int line)
    {
        SkipSpaces(text, ref position);
        var start = position;
        if (position < text.Length && text[position] is '"' or '\'')
        {
            var quote = text[position++];
            while (position < text.Length && text[position] != quote)
            {
                position += text[position] == '\\' && quote == '"' ? 2 : 1;
            }

            if (position >= text.Length)
            {
                throw Fail("A string is not closed", line);
            }

            position++;
            return text[start..position];
        }

        while (position < text.Length && text[position] is not (',' or ']' or '}') && !(stopAtColon && text[position] == ':'))
        {
            position++;
        }

        return text[start..position].Trim();
    }

    private static void SkipSpaces(string text, ref int position)
    {
        while (position < text.Length && text[position] == ' ')
        {
            position++;
        }
    }

    private string Unquote(string text, int line)
    {
        if (text.Length >= 2 && text[0] == '\'' && text[^1] == '\'')
        {
            return text[1..^1].Replace("''", "'", StringComparison.Ordinal);
        }

        if (text.Length >= 2 && text[0] == '"' && text[^1] == '"')
        {
            var builder = new StringBuilder();
            for (var i = 1; i < text.Length - 1; i++)
            {
                var c = text[i];
                if (c != '\\')
                {
                    builder.Append(c);
                    continue;
                }

                if (++i >= text.Length - 1)
                {
                    throw Fail("A string ends with a backslash", line);
                }

                builder.Append(text[i] switch
                {
                    'n' => "\n",
                    't' => "\t",
                    'r' => "\r",
                    '0' => "\0",
                    '"' => "\"",
                    '\\' => "\\",
                    '/' => "/",
                    'u' when i + 4 < text.Length && int.TryParse(text.AsSpan(i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code) => UnicodeAt(ref i, code),
                    _ => throw Fail("Unknown escape sequence", line),
                });
            }

            return builder.ToString();
        }

        if (text.StartsWith('"') || text.StartsWith('\''))
        {
            throw Fail("A string is not closed", line);
        }

        return text;
    }

    private static string UnicodeAt(ref int i, int code)
    {
        i += 4;
        return ((char)code).ToString();
    }

    /// <summary>The colon that separates key from value: followed by a space or the end, and outside quotes.</summary>
    private static int FindMappingColon(string text)
    {
        var quote = '\0';
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quote != '\0')
            {
                if (c == quote)
                {
                    quote = '\0';
                }

                continue;
            }

            if (i == 0 && c is '"' or '\'')
            {
                quote = c;
                continue;
            }

            if (c is '[' or '{' && i == 0)
            {
                return -1;
            }

            if (c == ':' && (i + 1 == text.Length || text[i + 1] == ' '))
            {
                return i;
            }

            if (c == '#' && i > 0 && text[i - 1] == ' ')
            {
                return -1;
            }
        }

        return -1;
    }

    /// <summary>Removes a trailing " # comment" from a plain (unquoted) value.</summary>
    private static string StripComment(string value)
    {
        if (value.Length == 0 || value[0] is '"' or '\'')
        {
            return value;
        }

        var hash = value.IndexOf(" #", StringComparison.Ordinal);
        return hash >= 0 ? value[..hash].TrimEnd() : value;
    }

    private static bool IsSequenceItem(string text) => text == "-" || text.StartsWith("- ", StringComparison.Ordinal);

    private void SkipBlank()
    {
        while (_index < _lines.Count && _lines[_index].Indent == -1)
        {
            _index++;
        }
    }

    private ConfigFormatException Fail(string what, int? line = null) =>
        new($"{what} (line {line ?? (_index < _lines.Count ? _lines[_index].Line : _lines.Count)}).");
}
