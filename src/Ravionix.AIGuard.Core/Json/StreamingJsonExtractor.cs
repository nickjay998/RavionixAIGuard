using System.Globalization;
using System.Text.Json;

namespace Ravionix.AIGuard.Core.Json;

/// <summary>What the caller wants done with the value at a path.</summary>
public enum PathInterest
{
    /// <summary>Skip it, token by token, without turning any of it into strings or objects.</summary>
    Skip = 0,

    /// <summary>Not wanted itself, but something under it may be. Only containers can be descended.</summary>
    Descend = 1,

    /// <summary>Capture the raw bytes of the whole value.</summary>
    Capture = 2,
}

public enum ExtractStatus
{
    Ok = 0,
    Malformed = 1,
    TooDeep = 2,

    /// <summary>One token was larger than the memory budget, so the rest of the file could not be read.</summary>
    TokenTooLarge = 3,
}

/// <summary>A captured value: its path from the root, where it sits in the file, and its raw UTF-8 bytes.</summary>
public sealed record ExtractedValue(IReadOnlyList<string> Path, long Offset, ReadOnlyMemory<byte> Utf8);

public sealed record ExtractResult(
    ExtractStatus Status,
    IReadOnlyList<ExtractedValue> Values,
    IReadOnlyList<IReadOnlyList<string>> OversizedValues,
    long BytesRead,
    string? Error)
{
    /// <summary>Containers descended into (not captured), by path. Lets a caller list, say, every project key.</summary>
    public IReadOnlyList<IReadOnlyList<string>> Descended { get; init; } = [];
}

/// <summary>
/// Pulls selected values out of a large JSON file with bounded memory.
/// <para>
/// Built for ~/.claude.json, where older Claude Code versions kept prompt history. The file is
/// streamed through a rolling buffer. Values the caller does not want are skipped token by token:
/// their bytes pass through the buffer, but no string, number or object is ever created from them,
/// and property names below the interest depth are never decoded. Memory is bounded by the largest
/// single token or captured value, not by the size of the file.
/// </para>
/// </summary>
public static class StreamingJsonExtractor
{
    private const int InitialBufferBytes = 64 * 1024;

    /// <param name="stream">Read from its current position to the end.</param>
    /// <param name="interest">
    /// Decides per path. Called only for paths no deeper than <paramref name="maxInterestDepth"/>;
    /// anything deeper is inside a value that was already captured or skipped.
    /// </param>
    public static ExtractResult Extract(
        Stream stream,
        Func<IReadOnlyList<string>, PathInterest> interest,
        int maxInterestDepth,
        int maxDepth,
        int maxTokenBytes,
        int maxCaptureBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(interest);

        var values = new List<ExtractedValue>();
        var descended = new List<IReadOnlyList<string>>();
        var oversized = new List<IReadOnlyList<string>>();

        // Names of the containers currently descended into, and for each open container whether it is
        // an array and the index of its next element.
        var path = new List<string>();
        var frames = new Stack<(bool IsArray, int Index)>();

        var buffer = new byte[InitialBufferBytes];
        var filled = 0;
        long bufferStartOffset = 0;
        var isFinal = false;
        long totalRead = 0;
        var state = new JsonReaderState(new JsonReaderOptions { MaxDepth = maxDepth, CommentHandling = JsonCommentHandling.Disallow });

        var skipDepth = -1;        // inside an unwanted container until the reader returns to this depth
        long skipCaptureAt = -1;   // a wanted value too large to capture; skipped instead, reported once
        string? pendingName = null;
        var firstBlock = true;
        var done = false;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            while (!isFinal && filled < buffer.Length)
            {
                var got = stream.Read(buffer, filled, buffer.Length - filled);
                if (got == 0)
                {
                    isFinal = true;
                    break;
                }

                filled += got;
                totalRead += got;
            }

            var start = 0;
            if (firstBlock)
            {
                firstBlock = false;
                if (filled >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                {
                    start = 3;
                }
            }

            var reader = new Utf8JsonReader(buffer.AsSpan(start, filled - start), isFinal, state);
            long consumed;

            try
            {
                while (true)
                {
                    var beforeState = reader.CurrentState;
                    var beforeConsumed = reader.BytesConsumed;
                    var beforeName = pendingName;

                    if (!reader.Read())
                    {
                        consumed = reader.BytesConsumed;
                        state = reader.CurrentState;
                        break;
                    }

                    var token = reader.TokenType;

                    if (skipDepth >= 0)
                    {
                        if (token is JsonTokenType.EndObject or JsonTokenType.EndArray && reader.CurrentDepth == skipDepth)
                        {
                            skipDepth = -1;
                            Advance(frames);
                        }

                        continue;
                    }

                    if (token == JsonTokenType.PropertyName)
                    {
                        // Decoded only where the caller can still be interested in the value.
                        pendingName = path.Count < maxInterestDepth ? reader.GetString() : null;
                        continue;
                    }

                    if (token is JsonTokenType.EndObject or JsonTokenType.EndArray)
                    {
                        frames.Pop();
                        if (frames.Count == 0)
                        {
                            done = true;
                        }
                        else
                        {
                            path.RemoveAt(path.Count - 1);
                            Advance(frames);
                        }

                        continue;
                    }

                    // A value starts here.
                    var isRoot = frames.Count == 0;
                    var isContainer = token is JsonTokenType.StartObject or JsonTokenType.StartArray;
                    var absolute = bufferStartOffset + start + reader.TokenStartIndex;

                    if (isRoot)
                    {
                        if (isContainer)
                        {
                            frames.Push((token == JsonTokenType.StartArray, 0));
                        }
                        else
                        {
                            done = true;
                        }

                        continue;
                    }

                    var segment = frames.Peek().IsArray
                        ? frames.Peek().Index.ToString(CultureInfo.InvariantCulture)
                        : pendingName ?? string.Empty;
                    pendingName = null;
                    path.Add(segment);

                    var decision = path.Count <= maxInterestDepth ? interest(path) : PathInterest.Skip;

                    if (decision == PathInterest.Capture && absolute == skipCaptureAt)
                    {
                        oversized.Add(path.ToArray());
                        decision = PathInterest.Skip;
                    }

                    if (decision == PathInterest.Capture)
                    {
                        var probe = reader;
                        if (isContainer && !probe.TrySkip())
                        {
                            // Not all of the value is in the buffer yet. Rewind to just before it and
                            // read more; if it is already past the capture limit, skip it instead.
                            path.RemoveAt(path.Count - 1);
                            pendingName = beforeName;
                            state = beforeState;
                            consumed = beforeConsumed;
                            if (filled - start - beforeConsumed >= maxCaptureBytes)
                            {
                                skipCaptureAt = absolute;
                            }

                            break;
                        }

                        var length = probe.BytesConsumed - reader.TokenStartIndex;
                        if (length > maxCaptureBytes)
                        {
                            oversized.Add(path.ToArray());
                        }
                        else
                        {
                            var bytes = buffer.AsSpan(start + (int)reader.TokenStartIndex, (int)length).ToArray();
                            values.Add(new ExtractedValue(path.ToArray(), absolute, bytes));
                        }

                        reader = probe;
                        path.RemoveAt(path.Count - 1);
                        Advance(frames);
                        continue;
                    }

                    if (isContainer && decision == PathInterest.Descend)
                    {
                        descended.Add(path.ToArray());
                        frames.Push((token == JsonTokenType.StartArray, 0));
                        continue;
                    }

                    path.RemoveAt(path.Count - 1);

                    if (isContainer)
                    {
                        // Skip the whole container without materialising anything in it.
                        skipDepth = reader.CurrentDepth;
                        continue;
                    }

                    Advance(frames);
                }
            }
            catch (JsonException ex)
            {
                var deep = ex.Message.Contains("maximum configured depth", StringComparison.OrdinalIgnoreCase);
                return new ExtractResult(
                    deep ? ExtractStatus.TooDeep : ExtractStatus.Malformed,
                    values,
                    oversized,
                    totalRead,
                    deep ? $"Nested deeper than the {maxDepth}-level limit." : "Not valid JSON.")
                { Descended = descended };
            }
            catch (InvalidOperationException)
            {
                // A property name that is not valid UTF-8 cannot be decoded.
                return new ExtractResult(ExtractStatus.Malformed, values, oversized, totalRead, "Not valid UTF-8 text.") { Descended = descended };
            }

            if (isFinal)
            {
                return done
                    ? new ExtractResult(ExtractStatus.Ok, values, oversized, totalRead, null) { Descended = descended }
                    : new ExtractResult(ExtractStatus.Malformed, values, oversized, totalRead, "The file ends part-way through.") { Descended = descended };
            }

            // Keep the unconsumed tail at the front; grow only when the tail already fills the buffer.
            var keepFrom = start + (int)consumed;
            var tail = filled - keepFrom;
            bufferStartOffset += keepFrom;
            Buffer.BlockCopy(buffer, keepFrom, buffer, 0, tail);
            filled = tail;

            if (filled == buffer.Length)
            {
                var budget = Math.Max(maxTokenBytes, maxCaptureBytes) + 1024;
                if (buffer.Length >= budget)
                {
                    return new ExtractResult(ExtractStatus.TokenTooLarge, values, oversized, totalRead, $"One entry is larger than the {maxTokenBytes:N0}-byte memory limit.") { Descended = descended };
                }

                Array.Resize(ref buffer, Math.Min(buffer.Length * 2, budget));
            }
        }
    }

    private static void Advance(Stack<(bool IsArray, int Index)> frames)
    {
        if (frames.Count > 0 && frames.Peek().IsArray)
        {
            var top = frames.Pop();
            frames.Push((true, top.Index + 1));
        }
    }
}
