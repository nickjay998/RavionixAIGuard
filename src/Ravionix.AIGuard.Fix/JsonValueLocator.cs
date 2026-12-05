using System.Text;
using System.Text.Json;

namespace Ravionix.AIGuard.Fix;

/// <summary>Where one value sits in a JSON file, as byte offsets into the file (after any BOM).</summary>
internal readonly record struct ValueSpan(int Start, int End)
{
    public int Length => End - Start;
}

/// <summary>
/// Finds the bytes of one simple value (string, number, true, false, null) by JSON pointer, so a fix can
/// replace exactly those bytes and leave every other byte of the file as it was. Strict JSON only: no
/// comments, no trailing commas. A name that appears twice on the way to the value is refused, because
/// it would be unclear which copy Claude Code uses.
/// </summary>
internal static class JsonValueLocator
{
    private const int MaxDepth = 64;

    /// <summary>The UTF-8 byte order mark, kept as it was when present.</summary>
    public static int BomLength(ReadOnlySpan<byte> file) => file.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) ? 3 : 0;

    /// <summary>Splits an RFC 6901 pointer ("/a/b~1c") into its unescaped segments. Null when it is not one.</summary>
    public static IReadOnlyList<string>? Segments(string pointer)
    {
        if (string.IsNullOrEmpty(pointer) || pointer[0] != '/')
        {
            return null;
        }

        return pointer[1..].Split('/').Select(s => s.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal)).ToList();
    }

    /// <summary>
    /// Locates the value at <paramref name="pointer"/> in the whole file. On failure returns null and a
    /// fixed-text reason; nothing from the file is ever quoted.
    /// </summary>
    public static ValueSpan? Find(ReadOnlySpan<byte> file, string pointer, out string? refusal)
    {
        refusal = null;
        var path = Segments(pointer);
        if (path is null || path.Count == 0)
        {
            refusal = "The setting's location is not valid.";
            return null;
        }

        var bom = BomLength(file);
        var reader = new Utf8JsonReader(file[bom..], new JsonReaderOptions
        {
            MaxDepth = MaxDepth,
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
        });

        try
        {
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                refusal = "The file is not a JSON object.";
                return null;
            }

            var found = FindIn(ref reader, path, 0, ref refusal);
            if (refusal is not null)
            {
                return null;
            }

            // Nothing may follow the root object.
            if (reader.Read())
            {
                refusal = "The file has text after its closing brace.";
                return null;
            }

            if (found is null)
            {
                refusal = "The setting is no longer in the file.";
                return null;
            }

            return new ValueSpan(found.Value.Start + bom, found.Value.End + bom);
        }
        catch (JsonException)
        {
            refusal = "The file is not strict JSON.";
            return null;
        }
        catch (InvalidOperationException)
        {
            refusal = "The file holds text that cannot be read safely.";
            return null;
        }
    }

    /// <summary>True when the raw JSON value bytes mean the same value as <paramref name="expectedJson"/>.</summary>
    public static bool SameValue(ReadOnlySpan<byte> raw, string expectedJson)
    {
        try
        {
            using var actual = JsonDocument.Parse(raw.ToArray());
            using var expected = JsonDocument.Parse(expectedJson);
            return JsonElement.DeepEquals(actual.RootElement, expected.RootElement);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>The file with the value at <paramref name="span"/> replaced by <paramref name="newJson"/>.</summary>
    public static byte[] Splice(ReadOnlySpan<byte> file, ValueSpan span, string newJson)
    {
        var replacement = Encoding.UTF8.GetBytes(newJson);
        var result = new byte[file.Length - span.Length + replacement.Length];
        file[..span.Start].CopyTo(result);
        replacement.CopyTo(result.AsSpan(span.Start));
        file[span.End..].CopyTo(result.AsSpan(span.Start + replacement.Length));
        return result;
    }

    /// <summary>The reader is on a StartObject; on return it is on the matching EndObject.</summary>
    private static ValueSpan? FindIn(ref Utf8JsonReader reader, IReadOnlyList<string> path, int index, ref string? refusal)
    {
        ValueSpan? found = null;
        var matches = 0;

        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            var name = reader.GetString();
            reader.Read();

            if (!string.Equals(name, path[index], StringComparison.Ordinal))
            {
                reader.Skip();
                continue;
            }

            if (++matches > 1)
            {
                refusal = "A name on the way to this setting appears more than once in the file.";
                return null;
            }

            if (index == path.Count - 1)
            {
                if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
                {
                    refusal = "The setting is a list or an object, not a single value.";
                    return null;
                }

                found = new ValueSpan((int)reader.TokenStartIndex, (int)reader.BytesConsumed);
            }
            else if (reader.TokenType == JsonTokenType.StartObject)
            {
                found = FindIn(ref reader, path, index + 1, ref refusal);
                if (refusal is not null)
                {
                    return null;
                }
            }
            else
            {
                reader.Skip();
            }
        }

        return found;
    }
}
