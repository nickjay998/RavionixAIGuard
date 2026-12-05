using System.Text.Json;

namespace Ravionix.AIGuard.Core.Json;

public enum JsonParseStatus
{
    /// <summary>Strict JSON, as Claude Code requires.</summary>
    Ok = 0,

    /// <summary>
    /// Parses only with comments or trailing commas allowed. Claude Code reports such a settings file as
    /// a Settings Error; we still read it, fail-safe, and say so.
    /// </summary>
    Lenient = 1,

    Malformed = 2,
    TooDeep = 3,
    NotAnObject = 4,
}

/// <summary>
/// The outcome of parsing a config file. On failure, <see cref="Error"/> is fixed text plus a position,
/// never a quote from the file, because a parser message can echo content.
/// </summary>
public sealed class JsonParseResult : IDisposable
{
    internal JsonParseResult(JsonParseStatus status, JsonDocument? document, string? error, bool hadBom)
    {
        Status = status;
        Document = document;
        Error = error;
        HadByteOrderMark = hadBom;
    }

    public JsonParseStatus Status { get; }

    public JsonDocument? Document { get; }

    public string? Error { get; }

    public bool HadByteOrderMark { get; }

    public bool IsUsable => Document is not null && Status is JsonParseStatus.Ok or JsonParseStatus.Lenient;

    public void Dispose() => Document?.Dispose();
}

/// <summary>Parses untrusted JSON with fixed depth limits and no type binding.</summary>
public static class JsonInput
{
    public static JsonParseResult ParseObject(ReadOnlyMemory<byte> utf8, int maxDepth)
    {
        var hadBom = utf8.Span.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]);
        if (hadBom)
        {
            utf8 = utf8[3..];
        }

        // JsonDocument defers UTF-8 validation of string contents until they are read, and reading an
        // invalid one throws. Validate everything up front so a hostile file fails here, cleanly.
        if (!System.Text.Unicode.Utf8.IsValid(utf8.Span))
        {
            return new JsonParseResult(JsonParseStatus.Malformed, null, "Not valid UTF-8 text.", hadBom);
        }

        var strict = new JsonDocumentOptions
        {
            MaxDepth = maxDepth,
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
        };

        if (TryParse(utf8, strict, out var document, out var error, out var tooDeep))
        {
            return Wrap(JsonParseStatus.Ok, document!, hadBom, utf8);
        }

        if (tooDeep)
        {
            return new JsonParseResult(JsonParseStatus.TooDeep, null, error, hadBom);
        }

        var lenient = strict with
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        };

        if (TryParse(utf8, lenient, out document, out _, out _))
        {
            return Wrap(JsonParseStatus.Lenient, document!, hadBom, utf8);
        }

        return new JsonParseResult(JsonParseStatus.Malformed, null, error, hadBom);
    }

    /// <summary>
    /// Parses one already-extracted value of any kind, strictly. Returns null when it is not valid
    /// JSON. The caller disposes the document.
    /// </summary>
    public static JsonDocument? ParseObjectOrValue(ReadOnlyMemory<byte> utf8, int maxDepth)
    {
        if (!System.Text.Unicode.Utf8.IsValid(utf8.Span))
        {
            return null;
        }

        var options = new JsonDocumentOptions { MaxDepth = maxDepth, CommentHandling = JsonCommentHandling.Disallow };
        if (!TryParse(utf8, options, out var document, out _, out _))
        {
            return null;
        }

        if (!HasReadableText(document!, utf8.Span))
        {
            document!.Dispose();
            return null;
        }

        return document;
    }

    /// <summary>The error text for a document holding a \u escape that is not valid Unicode.</summary>
    public const string InvalidTextError = "Holds a \\u escape that is not valid Unicode text (a lone surrogate), so its strings cannot be read safely.";

    /// <summary>
    /// True when every string and property name in the document can be read. JSON allows escapes such as
    /// "\uD800" (half of a surrogate pair) that are valid UTF-8 on disk but throw when read as text; a
    /// hostile config used that to abort the whole scan (fuzzing, M7a). Checked once, here, so every
    /// reader downstream can call GetString safely.
    /// </summary>
    public static bool HasReadableText(JsonDocument document, ReadOnlySpan<byte> utf8)
    {
        ArgumentNullException.ThrowIfNull(document);
        return utf8.IndexOf("\\u"u8) < 0 || Readable(document.RootElement);

        static bool Readable(JsonElement element)
        {
            try
            {
                switch (element.ValueKind)
                {
                    case JsonValueKind.String:
                        _ = element.GetString();
                        return true;
                    case JsonValueKind.Object:
                        foreach (var property in element.EnumerateObject())
                        {
                            _ = property.Name;
                            if (!Readable(property.Value))
                            {
                                return false;
                            }
                        }

                        return true;
                    case JsonValueKind.Array:
                        foreach (var item in element.EnumerateArray())
                        {
                            if (!Readable(item))
                            {
                                return false;
                            }
                        }

                        return true;
                    default:
                        return true;
                }
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    private static JsonParseResult Wrap(JsonParseStatus status, JsonDocument document, bool hadBom, ReadOnlyMemory<byte> utf8)
    {
        if (!HasReadableText(document, utf8.Span))
        {
            document.Dispose();
            return new JsonParseResult(JsonParseStatus.Malformed, null, InvalidTextError, hadBom);
        }

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            return new JsonParseResult(JsonParseStatus.NotAnObject, null, "The file is valid JSON but not an object.", hadBom);
        }

        return new JsonParseResult(status, document, null, hadBom);
    }

    private static bool TryParse(ReadOnlyMemory<byte> utf8, JsonDocumentOptions options, out JsonDocument? document, out string? error, out bool tooDeep)
    {
        tooDeep = false;
        try
        {
            document = JsonDocument.Parse(utf8, options);
            error = null;
            return true;
        }
        catch (JsonException ex)
        {
            document = null;
            tooDeep = ex.Message.Contains("maximum configured depth", StringComparison.OrdinalIgnoreCase);
            error = tooDeep
                ? $"Nested deeper than the {options.MaxDepth}-level limit."
                : $"Not valid JSON (line {(ex.LineNumber ?? 0) + 1}, byte {(ex.BytePositionInLine ?? 0) + 1}).";
            return false;
        }
        catch (ArgumentException)
        {
            // Invalid UTF-8 surfaces here on some inputs.
            document = null;
            error = "Not valid UTF-8 text.";
            return false;
        }
    }
}
