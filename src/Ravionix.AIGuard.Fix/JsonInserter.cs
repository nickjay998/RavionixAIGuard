using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Fix;

/// <summary>Bytes a fix added at an offset. Undo removes exactly these bytes, newest first.</summary>
public sealed record FixInsertion(int Offset, string Text);

/// <summary>One object or array in a file: where it opens and closes and where its last child sits.</summary>
internal sealed record ContainerSpan(bool IsObject, int Open, int Close, int? LastStart, int? LastEnd, string? Separator, IReadOnlyList<string> Names, IReadOnlyList<ValueSpan> Items);

/// <summary>
/// Adds one member to an object, or one item to an array, and leaves every other byte as it was (F2). The
/// new text copies the file's own style: its line ending (CRLF or LF), the indentation of the last child,
/// and the separator after the last member's name. A missing object or array on the way is created as one
/// compact member of the deepest one that exists. Strict JSON only; a name that appears twice on the way,
/// a member that already exists or an item already in the array is refused.
/// </summary>
internal static class JsonInserter
{
    private const int MaxDepth = 64;

    private static readonly JsonSerializerOptions Compact = new() { Encoder = JavaScriptEncoder.Default };

    /// <summary>A JSON string literal for <paramref name="text"/>.</summary>
    public static string Quote(string text) => JsonSerializer.Serialize(text, Compact);

    /// <summary>
    /// Adds <paramref name="valueJson"/> at <paramref name="memberPath"/> (the new member's own pointer), creating
    /// missing parent objects.
    /// </summary>
    public static (byte[]? Result, FixInsertion? Done, string? Refusal) AddMember(byte[] file, string memberPath, string valueJson)
    {
        var segments = JsonValueLocator.Segments(memberPath);
        if (segments is null || segments.Count == 0)
        {
            return (null, null, "The setting's location is not valid.");
        }

        return Add(file, segments, valueJson, item: false);
    }

    /// <summary>Appends <paramref name="itemJson"/> to the array at <paramref name="arrayPath"/>, creating it and its parents if missing.</summary>
    public static (byte[]? Result, FixInsertion? Done, string? Refusal) AddItem(byte[] file, string arrayPath, string itemJson)
    {
        var segments = JsonValueLocator.Segments(arrayPath);
        if (segments is null || segments.Count == 0)
        {
            return (null, null, "The list's location is not valid.");
        }

        return Add(file, segments, itemJson, item: true);
    }

    /// <summary>Removes an insertion, only if the bytes at its offset are exactly what was inserted.</summary>
    public static (byte[]? Result, string? Refusal) Remove(byte[] file, FixInsertion insertion)
    {
        var text = Encoding.UTF8.GetBytes(insertion.Text);
        if (insertion.Offset < 0 || insertion.Offset + text.Length > file.Length || !file.AsSpan(insertion.Offset, text.Length).SequenceEqual(text))
        {
            return (null, "The added lines are not where the fix put them.");
        }

        return ([.. file.AsSpan(0, insertion.Offset), .. file.AsSpan(insertion.Offset + text.Length)], null);
    }

    /// <summary>
    /// F9: cuts one item out of an array (<paramref name="itemPointer"/> ends in its index), with the comma and
    /// spacing that belonged to it, so the rest of the file keeps its own style. The cut bytes and where they
    /// were come back as a <see cref="FixInsertion"/>, which <see cref="Restore"/> puts back exactly.
    /// <list type="bullet">
    /// <item>A later item takes the comma before it: <c>[a, b]</c> loses <c>", b"</c>.</item>
    /// <item>The first of several takes the comma after it and the spacing up to the next: <c>[a, b]</c> loses <c>"a, "</c>.</item>
    /// <item>The only item takes everything between the brackets: <c>[ a ]</c> becomes <c>[]</c>.</item>
    /// </list>
    /// </summary>
    public static (byte[]? Result, FixInsertion? Done, string? Refusal) RemoveItem(byte[] file, string itemPointer)
    {
        var segments = JsonValueLocator.Segments(itemPointer);
        if (segments is not { Count: >= 2 } || !int.TryParse(segments[^1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var index))
        {
            return (null, null, "The entry's location is not valid.");
        }

        var list = Container(file, JsonPointer.Of([.. segments.Take(segments.Count - 1)]), out var refusal, out _);
        if (list is null)
        {
            return (null, null, refusal);
        }

        if (list.IsObject || index >= list.Items.Count)
        {
            return (null, null, "The entry is no longer in the list.");
        }

        var items = list.Items;
        var (start, end) = items.Count == 1 ? (list.Open + 1, list.Close)
            : index > 0 ? (items[index - 1].End, items[index].End)
            : (items[0].Start, items[1].Start);
        var text = Encoding.UTF8.GetString(file, start, end - start);
        return ([.. file.AsSpan(0, start), .. file.AsSpan(end)], new FixInsertion(start, text), null);
    }

    /// <summary>Puts back bytes a removal cut, at the same place. The caller has checked the file is exactly as the removal left it.</summary>
    public static (byte[]? Result, string? Refusal) Restore(byte[] file, FixInsertion removed)
    {
        if (removed.Offset < 0 || removed.Offset > file.Length)
        {
            return (null, "The removed entry's place is not in the file.");
        }

        return ([.. file.AsSpan(0, removed.Offset), .. Encoding.UTF8.GetBytes(removed.Text), .. file.AsSpan(removed.Offset)], null);
    }

    /// <summary>The object or array at <paramref name="pointer"/> ("" is the root object), or null with a reason.</summary>
    public static ContainerSpan? Container(ReadOnlySpan<byte> file, string pointer, out string? refusal, out bool missing)
    {
        refusal = null;
        missing = false;
        var path = pointer.Length == 0 ? [] : JsonValueLocator.Segments(pointer);
        if (path is null)
        {
            refusal = "The setting's location is not valid.";
            return null;
        }

        var bom = JsonValueLocator.BomLength(file);
        var reader = new Utf8JsonReader(file[bom..], new JsonReaderOptions { MaxDepth = MaxDepth, CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false });

        try
        {
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                refusal = "The file is not a JSON object.";
                return null;
            }

            var found = path.Count == 0 ? Scan(ref reader, file[bom..]) : Walk(ref reader, file[bom..], path, 0, ref refusal);
            if (refusal is not null)
            {
                return null;
            }

            if (reader.Read())
            {
                refusal = "The file has text after its closing brace.";
                return null;
            }

            if (found is null)
            {
                missing = true;
                refusal = "The object or list is not in the file.";
                return null;
            }

            return Shift(found, bom);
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

    private static (byte[]? Result, FixInsertion? Done, string? Refusal) Add(byte[] file, IReadOnlyList<string> segments, string json, bool item)
    {
        // The deepest existing container on the path. For an item the array itself may exist; for a member,
        // the parent object must (or is created).
        var containerDepth = item ? segments.Count : segments.Count - 1;
        for (var depth = containerDepth; depth >= 0; depth--)
        {
            var pointer = depth == 0 ? string.Empty : JsonPointer.Of([.. segments.Take(depth)]);
            var container = Container(file, pointer, out var refusal, out var missing);
            if (container is null)
            {
                if (missing)
                {
                    continue;
                }

                return (null, null, refusal);
            }

            if (!container.IsObject && depth != segments.Count)
            {
                return (null, null, "A setting on the way is a list, not an object.");
            }

            string member;
            if (depth == segments.Count)
            {
                // The array exists: append the item, unless it is already there.
                if (container.IsObject)
                {
                    return (null, null, "The setting is an object, not a list.");
                }

                if (container.Items.Any(i => JsonValueLocator.SameValue(file.AsSpan(i.Start, i.Length), json)))
                {
                    return (null, null, "That entry is already in the list.");
                }

                member = json;
            }
            else
            {
                var name = segments[depth];
                if (container.Names.Contains(name, StringComparer.Ordinal))
                {
                    return (null, null, "That setting is already in the file.");
                }

                // Wrap what is missing below this level: {"deny": ["Read(...)"]} and the like.
                var value = item ? $"[{json}]" : json;
                for (var i = segments.Count - 1; i > depth; i--)
                {
                    value = $"{{{Quote(segments[i])}: {value}}}";
                }

                member = Quote(name) + (container.Separator ?? ": ") + value;
            }

            var (offset, text) = Placement(file, container, member);
            var bytes = Encoding.UTF8.GetBytes(text);
            byte[] result = [.. file.AsSpan(0, offset), .. bytes, .. file.AsSpan(offset)];
            return (result, new FixInsertion(offset, text), null);
        }

        return (null, null, "The file has no root object.");
    }

    /// <summary>Where the new child goes and the exact text, in the file's own style.</summary>
    private static (int Offset, string Text) Placement(byte[] file, ContainerSpan container, string member)
    {
        var newline = file.AsSpan().IndexOf("\r\n"u8) >= 0 ? "\r\n" : "\n";
        var multiline = file.AsSpan(container.Open, container.Close - container.Open).IndexOf((byte)'\n') >= 0;

        if (container.LastEnd is { } lastEnd)
        {
            return multiline
                ? (lastEnd, "," + newline + Indent(file, container.LastStart!.Value) + member)
                : (lastEnd, ", " + member);
        }

        if (!multiline)
        {
            return (container.Open + 1, member);
        }

        // An empty object or list spread over lines: one level deeper than its closing bracket.
        var closing = Indent(file, container.Close);
        var unit = closing.Contains('\t', StringComparison.Ordinal) ? "\t" : "  ";
        return (container.Open + 1, newline + closing + unit + member);
    }

    /// <summary>The spaces and tabs at the start of the line holding <paramref name="position"/>.</summary>
    private static string Indent(byte[] file, int position)
    {
        var lineStart = file.AsSpan(0, position).LastIndexOf((byte)'\n') + 1;
        var end = lineStart;
        while (end < position && file[end] is (byte)' ' or (byte)'\t')
        {
            end++;
        }

        return Encoding.ASCII.GetString(file, lineStart, end - lineStart);
    }

    private static ContainerSpan? Walk(ref Utf8JsonReader reader, ReadOnlySpan<byte> file, IReadOnlyList<string> path, int index, ref string? refusal)
    {
        ContainerSpan? found = null;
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

            if (index == path.Count - 1 && reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                found = Scan(ref reader, file);
            }
            else if (index < path.Count - 1 && reader.TokenType == JsonTokenType.StartObject)
            {
                found = Walk(ref reader, file, path, index + 1, ref refusal);
                if (refusal is not null)
                {
                    return null;
                }
            }
            else
            {
                refusal = "A setting on the way is not an object or a list.";
                return null;
            }
        }

        return found;
    }

    /// <summary>The reader is on a StartObject or StartArray; on return it is on the matching end token.</summary>
    private static ContainerSpan Scan(ref Utf8JsonReader reader, ReadOnlySpan<byte> file)
    {
        var isObject = reader.TokenType == JsonTokenType.StartObject;
        var open = (int)reader.TokenStartIndex;
        var names = new List<string>();
        var items = new List<ValueSpan>();
        int? lastStart = null;
        int? lastEnd = null;
        string? separator = null;

        while (reader.Read() && reader.TokenType is not (JsonTokenType.EndObject or JsonTokenType.EndArray))
        {
            var childStart = (int)reader.TokenStartIndex;
            if (isObject)
            {
                names.Add(reader.GetString()!);

                // The name token ends at its closing quote; the separator is everything up to the value,
                // colon and spaces included, as the file writes it.
                var nameEnd = (int)reader.TokenStartIndex + reader.ValueSpan.Length + 2;
                reader.Read();
                separator = Encoding.UTF8.GetString(file[nameEnd..(int)reader.TokenStartIndex]);
            }

            var valueStart = (int)reader.TokenStartIndex;
            reader.Skip();
            var valueEnd = (int)reader.BytesConsumed;
            items.Add(new ValueSpan(valueStart, valueEnd));
            lastStart = childStart;
            lastEnd = valueEnd;
        }

        return new ContainerSpan(isObject, open, (int)reader.TokenStartIndex, lastStart, lastEnd, separator, names, items);
    }

    private static ContainerSpan Shift(ContainerSpan c, int bom) => c with
    {
        Open = c.Open + bom,
        Close = c.Close + bom,
        LastStart = c.LastStart + bom,
        LastEnd = c.LastEnd + bom,
        Items = c.Items.Select(i => new ValueSpan(i.Start + bom, i.End + bom)).ToList(),
    };
}
