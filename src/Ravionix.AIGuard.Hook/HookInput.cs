using System.Text.Json;

namespace Ravionix.AIGuard.Hook;

/// <summary>
/// F27: reads Claude Code's hook input from stdin as a stream and keeps only five top-level strings: hook_event_name,
/// permission_mode, session_id, cwd and tool_name. Every other value (prompt, transcript_path, tool_input,
/// tool_response and anything new) is stepped over by the JSON reader and never turned into a string. Reading stops
/// as soon as all five are found. Input past <see cref="MaxInputBytes"/>, or anything malformed, gives null.
/// </summary>
internal static class HookInput
{
    public const long MaxInputBytes = 64L * 1024 * 1024;

    private const int MaxValueChars = 4096;

    private static readonly string[] Wanted = ["hook_event_name", "permission_mode", "session_id", "cwd", "tool_name"];

    public static Dictionary<string, string>? Read(Stream input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var found = new Dictionary<string, string>(StringComparer.Ordinal);
        var buffer = new byte[16 * 1024];
        var filled = 0;
        long total = 0;
        var final = false;
        var state = new JsonReaderState(new JsonReaderOptions { MaxDepth = 256 });
        string? wanted = null;

        while (true)
        {
            if (!final)
            {
                var n = input.Read(buffer, filled, buffer.Length - filled);
                final = n == 0;
                var first = total == 0;
                filled += n;
                total += n;

                // A UTF-8 byte-order mark at the very start (some shells add one) is not JSON; it is dropped.
                if (first && filled >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                {
                    Buffer.BlockCopy(buffer, 3, buffer, 0, filled - 3);
                    filled -= 3;
                }
                if (total > MaxInputBytes)
                {
                    return null;
                }
            }

            var reader = new Utf8JsonReader(buffer.AsSpan(0, filled), final, state);
            try
            {
                while (reader.Read())
                {
                    if (reader.CurrentDepth != 1)
                    {
                        continue;
                    }

                    if (reader.TokenType == JsonTokenType.PropertyName)
                    {
                        wanted = null;
                        foreach (var name in Wanted)
                        {
                            if (reader.ValueTextEquals(name))
                            {
                                wanted = name;
                                break;
                            }
                        }
                    }
                    else
                    {
                        // Only a wanted name's own string value is ever read; an object or array value is stepped over.
                        if (wanted is not null && reader.TokenType == JsonTokenType.String && !found.ContainsKey(wanted))
                        {
                            var value = reader.GetString()!;
                            found[wanted] = value.Length <= MaxValueChars ? value : value[..MaxValueChars];
                            if (found.Count == Wanted.Length)
                            {
                                return found;
                            }
                        }

                        wanted = null;
                    }
                }
            }
            catch (JsonException)
            {
                return null;
            }

            if (final)
            {
                break;
            }

            // Keep the unread part of an unfinished token; make room for a token longer than the buffer.
            var consumed = (int)reader.BytesConsumed;
            state = reader.CurrentState;
            Buffer.BlockCopy(buffer, consumed, buffer, 0, filled - consumed);
            filled -= consumed;
            if (filled == buffer.Length)
            {
                Array.Resize(ref buffer, buffer.Length * 2);
            }
        }

        return found.ContainsKey("hook_event_name") ? found : null;
    }
}
