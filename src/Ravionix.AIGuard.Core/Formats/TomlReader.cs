using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Ravionix.AIGuard.Core.Formats;

/// <summary>A TOML or YAML file that could not be read. The message is fixed text plus a line number.</summary>
public sealed class ConfigFormatException(string message) : Exception(message)
{
}

/// <summary>
/// Reads TOML (the subset agents use: tables, array tables, dotted and quoted keys, strings of all
/// four kinds, numbers, booleans, dates as text, arrays and inline tables) into a JSON tree, so the
/// same rule code can read Codex's config.toml as reads JSON files.
/// <para>
/// Written for hostile input rather than taken from a library: nesting is capped (no recursion an
/// attacker can drive into a stack overflow, which .NET cannot catch), the input is already
/// size-capped by the caller, nothing is bound to types, and any error stops the read with a line
/// number and no quote from the file.
/// </para>
/// </summary>
public sealed class TomlReader
{
    private readonly string _text;
    private readonly int _maxDepth;
    private int _pos;
    private int _line = 1;

    private TomlReader(string text, int maxDepth)
    {
        _text = text;
        _maxDepth = maxDepth;
    }

    public static JsonObject Parse(string text, int maxDepth = 32)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new TomlReader(text.TrimStart('﻿'), maxDepth).ParseDocument();
    }

    private JsonObject ParseDocument()
    {
        var root = new JsonObject();
        var current = root;

        while (true)
        {
            SkipWhitespaceAndNewlines();
            if (AtEnd)
            {
                return root;
            }

            if (Peek == '[')
            {
                var isArrayTable = Peek2 == '[';
                _pos += isArrayTable ? 2 : 1;
                SkipInlineSpace();
                var path = ParseKey();
                SkipInlineSpace();
                Expect(']');
                if (isArrayTable)
                {
                    Expect(']');
                }

                EndOfLine();
                current = isArrayTable ? AppendArrayTable(root, path) : OpenTable(root, path);
                continue;
            }

            var key = ParseKey();
            SkipInlineSpace();
            Expect('=');
            SkipInlineSpace();
            var value = ParseValue(depth: 1);
            Assign(current, key, value);
            EndOfLine();
        }
    }

    private JsonObject OpenTable(JsonObject root, List<string> path)
    {
        var node = root;
        foreach (var segment in path)
        {
            node = node[segment] switch
            {
                null => (JsonObject)(node[segment] = new JsonObject()),
                JsonObject existing => existing,
                JsonArray array when array.Count > 0 && array[^1] is JsonObject last => last,
                _ => throw Fail("A table name repeats a key that already has a value"),
            };
        }

        return node;
    }

    private JsonObject AppendArrayTable(JsonObject root, List<string> path)
    {
        var parent = OpenTable(root, path.GetRange(0, path.Count - 1));
        var name = path[^1];
        if (parent[name] is null)
        {
            parent[name] = new JsonArray();
        }

        if (parent[name] is not JsonArray array)
        {
            throw Fail("An array table repeats a key that already has a value");
        }

        var table = new JsonObject();
        array.Add(table);
        return table;
    }

    private void Assign(JsonObject table, List<string> key, JsonNode? value)
    {
        var node = table;
        for (var i = 0; i < key.Count - 1; i++)
        {
            node = node[key[i]] switch
            {
                null => (JsonObject)(node[key[i]] = new JsonObject()),
                JsonObject existing => existing,
                _ => throw Fail("A dotted key repeats a key that already has a value"),
            };
        }

        if (node.ContainsKey(key[^1]))
        {
            throw Fail("A key is defined twice");
        }

        node[key[^1]] = value;
    }

    private List<string> ParseKey()
    {
        var parts = new List<string>();
        while (true)
        {
            SkipInlineSpace();
            parts.Add(Peek switch
            {
                '"' => ParseBasicString(),
                '\'' => ParseLiteralString(),
                _ => ParseBareKey(),
            });
            SkipInlineSpace();
            if (Peek != '.')
            {
                return parts;
            }

            // A table name or dotted key nests one object per segment. Without this bound a hostile
            // "[a.a.a...]" built an object tens of thousands deep and overflowed the stack (fuzzing, M7a).
            if (parts.Count >= _maxDepth)
            {
                throw Fail("A key has too many dotted parts");
            }

            _pos++;
        }
    }

    private string ParseBareKey()
    {
        var start = _pos;
        while (!AtEnd && (char.IsAsciiLetterOrDigit(Peek) || Peek is '_' or '-'))
        {
            _pos++;
        }

        if (_pos == start)
        {
            throw Fail("Expected a key");
        }

        return _text[start.._pos];
    }

    private JsonNode? ParseValue(int depth)
    {
        if (depth > _maxDepth)
        {
            throw Fail("Nested too deeply");
        }

        if (AtEnd)
        {
            throw Fail("Expected a value");
        }

        switch (Peek)
        {
            case '"':
                return JsonValue.Create(StartsWith("\"\"\"") ? ParseMultilineBasic() : ParseBasicString());
            case '\'':
                return JsonValue.Create(StartsWith("'''") ? ParseMultilineLiteral() : ParseLiteralString());
            case '[':
                return ParseArray(depth);
            case '{':
                return ParseInlineTable(depth);
        }

        if (StartsWith("true") && !IsBareChar(At(_pos + 4)))
        {
            _pos += 4;
            return JsonValue.Create(true);
        }

        if (StartsWith("false") && !IsBareChar(At(_pos + 5)))
        {
            _pos += 5;
            return JsonValue.Create(false);
        }

        // Numbers and dates: read the token, keep integers as numbers and everything else as text.
        var start = _pos;
        while (!AtEnd && (char.IsAsciiLetterOrDigit(Peek) || Peek is '+' or '-' or '.' or '_' or ':' || (Peek == ' ' && IsDateTimeSpace())))
        {
            _pos++;
        }

        var token = _text[start.._pos];
        if (token.Length == 0)
        {
            throw Fail("Expected a value");
        }

        return long.TryParse(token.Replace("_", string.Empty, StringComparison.Ordinal), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number)
            ? JsonValue.Create(number)
            : JsonValue.Create(token);
    }

    private bool IsDateTimeSpace() =>
        _pos > 0 && char.IsAsciiDigit(_text[_pos - 1]) && char.IsAsciiDigit(At(_pos + 1)) && At(_pos + 3) == ':';

    private JsonArray ParseArray(int depth)
    {
        Expect('[');
        var array = new JsonArray();
        while (true)
        {
            SkipWhitespaceNewlinesAndComments();
            if (Peek == ']')
            {
                _pos++;
                return array;
            }

            array.Add(ParseValue(depth + 1));
            SkipWhitespaceNewlinesAndComments();
            if (Peek == ',')
            {
                _pos++;
                continue;
            }

            Expect(']');
            return array;
        }
    }

    private JsonObject ParseInlineTable(int depth)
    {
        Expect('{');
        var table = new JsonObject();
        SkipInlineSpace();
        if (Peek == '}')
        {
            _pos++;
            return table;
        }

        while (true)
        {
            var key = ParseKey();
            SkipInlineSpace();
            Expect('=');
            SkipInlineSpace();
            Assign(table, key, ParseValue(depth + 1));
            SkipInlineSpace();
            if (Peek == ',')
            {
                _pos++;
                continue;
            }

            Expect('}');
            return table;
        }
    }

    private string ParseBasicString()
    {
        Expect('"');
        var builder = new StringBuilder();
        while (true)
        {
            if (AtEnd || Peek == '\n')
            {
                throw Fail("A string is not closed");
            }

            var c = _text[_pos++];
            if (c == '"')
            {
                return builder.ToString();
            }

            if (c == '\\')
            {
                AppendEscape(builder);
                continue;
            }

            builder.Append(c);
        }
    }

    private string ParseLiteralString()
    {
        Expect('\'');
        var start = _pos;
        while (!AtEnd && Peek != '\'' && Peek != '\n')
        {
            _pos++;
        }

        if (AtEnd || Peek == '\n')
        {
            throw Fail("A string is not closed");
        }

        var value = _text[start.._pos];
        _pos++;
        return value;
    }

    private string ParseMultilineBasic()
    {
        _pos += 3;
        SkipOneNewline();
        var builder = new StringBuilder();
        while (true)
        {
            if (AtEnd)
            {
                throw Fail("A string is not closed");
            }

            if (StartsWith("\"\"\""))
            {
                _pos += 3;
                return builder.ToString();
            }

            var c = _text[_pos++];
            if (c == '\n')
            {
                _line++;
            }

            if (c == '\\')
            {
                if (char.IsWhiteSpace(Peek))
                {
                    // Line-ending backslash: trim the newline and leading whitespace that follow.
                    while (!AtEnd && char.IsWhiteSpace(Peek))
                    {
                        if (Peek == '\n')
                        {
                            _line++;
                        }

                        _pos++;
                    }

                    continue;
                }

                AppendEscape(builder);
                continue;
            }

            builder.Append(c);
        }
    }

    private string ParseMultilineLiteral()
    {
        _pos += 3;
        SkipOneNewline();
        var end = _text.IndexOf("'''", _pos, StringComparison.Ordinal);
        if (end < 0)
        {
            throw Fail("A string is not closed");
        }

        var value = _text[_pos..end];
        _line += value.Count(ch => ch == '\n');
        _pos = end + 3;
        return value;
    }

    private void AppendEscape(StringBuilder builder)
    {
        if (AtEnd)
        {
            throw Fail("A string is not closed");
        }

        var e = _text[_pos++];
        switch (e)
        {
            case 'b': builder.Append('\b'); break;
            case 't': builder.Append('\t'); break;
            case 'n': builder.Append('\n'); break;
            case 'f': builder.Append('\f'); break;
            case 'r': builder.Append('\r'); break;
            case 'e': builder.Append('\u001b'); break;
            case '"': builder.Append('"'); break;
            case '\\': builder.Append('\\'); break;
            case 'u': builder.Append(Unicode(4)); break;
            case 'U': builder.Append(Unicode(8)); break;
            default: throw Fail("Unknown escape sequence");
        }
    }

    private string Unicode(int digits)
    {
        if (_pos + digits > _text.Length
            || !int.TryParse(_text.AsSpan(_pos, digits), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code)
            || code > 0x10FFFF || code is >= 0xD800 and <= 0xDFFF)
        {
            throw Fail("Invalid unicode escape");
        }

        _pos += digits;
        return char.ConvertFromUtf32(code);
    }

    private void EndOfLine()
    {
        SkipInlineSpace();
        if (Peek == '#')
        {
            SkipComment();
        }

        if (AtEnd)
        {
            return;
        }

        if (Peek == '\r')
        {
            _pos++;
        }

        if (AtEnd)
        {
            return;
        }

        if (Peek != '\n')
        {
            throw Fail("Unexpected text after a value");
        }

        _pos++;
        _line++;
    }

    private void SkipWhitespaceAndNewlines()
    {
        while (!AtEnd)
        {
            if (Peek == '#')
            {
                SkipComment();
            }
            else if (Peek == '\n')
            {
                _line++;
                _pos++;
            }
            else if (char.IsWhiteSpace(Peek))
            {
                _pos++;
            }
            else
            {
                return;
            }
        }
    }

    private void SkipWhitespaceNewlinesAndComments() => SkipWhitespaceAndNewlines();

    private void SkipInlineSpace()
    {
        while (!AtEnd && Peek is ' ' or '\t')
        {
            _pos++;
        }
    }

    private void SkipComment()
    {
        while (!AtEnd && Peek != '\n')
        {
            _pos++;
        }
    }

    private void SkipOneNewline()
    {
        if (Peek == '\r')
        {
            _pos++;
        }

        if (Peek == '\n')
        {
            _pos++;
            _line++;
        }
    }

    private void Expect(char c)
    {
        if (AtEnd || Peek != c)
        {
            throw Fail($"Expected '{c}'");
        }

        _pos++;
    }

    private bool StartsWith(string s) => string.CompareOrdinal(_text, _pos, s, 0, s.Length) == 0;

    private static bool IsBareChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '-';

    private bool AtEnd => _pos >= _text.Length;

    private char Peek => AtEnd ? '\0' : _text[_pos];

    private char Peek2 => At(_pos + 1);

    private char At(int index) => index < _text.Length ? _text[index] : '\0';

    private ConfigFormatException Fail(string what) => new($"{what} (line {_line}).");
}
