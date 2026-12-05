using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F27 (Advisor, owner-approved 2026-10-29; design note section 51): what the Claude Code hook helper (aiguard-hook.exe)
/// tells the running app, over a local named pipe. Compiled into both the helper and Core (linked source, no other
/// dependency), so the two always agree. One message per connection: a small JSON object with the five allowed facts.
/// It is untrusted input to the app: it can only raise an alert.
/// </summary>
public static class LiveModeProtocol
{
    /// <summary>A message is never longer than this; the app reads no more.</summary>
    public const int MaxMessageBytes = 1024;

    /// <summary>
    /// F27c: the app's one-byte answer to a PreToolUse message: ask first. Any other byte, or none, means nothing. The
    /// helper never prints anything the app sends: on this byte it prints <see cref="AskJson"/>, its own fixed text.
    /// </summary>
    public const byte AskByte = 0x01;

    /// <summary>
    /// F27c: the only thing the helper ever writes to stdout: Claude Code's documented PreToolUse answer "ask"
    /// (https://code.claude.com/docs/en/hooks), so Claude shows its own permission prompt. Never allow, never deny, and
    /// never text from the app, so a program posing as AI Guard can at worst make Claude ask more.
    /// </summary>
    public const string AskJson =
        "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"ask\","
        + "\"permissionDecisionReason\":\"AI Guard's Live mode watch asks you first while this session is in auto or bypass permissions mode.\"}}";

    /// <summary>F27c: a message on the wire: two bytes of length (little-endian), then the message.</summary>
    public static byte[] Frame(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Length > MaxMessageBytes)
        {
            throw new ArgumentException("The message is too long.", nameof(message));
        }

        var framed = new byte[message.Length + 2];
        framed[0] = (byte)(message.Length & 0xFF);
        framed[1] = (byte)(message.Length >> 8);
        message.CopyTo(framed, 2);
        return framed;
    }

    public const int MaxEvent = 40;

    public const int MaxMode = 32;

    public const int MaxTool = 64;

    public const int MaxFolder = 512;

    /// <summary>
    /// The pipe, one per Windows user: the user's SID is in the name, and both ends use PipeOptions.CurrentUserOnly, so
    /// only this user's processes can open it and the helper only talks to a server this user owns.
    /// </summary>
    public static string PipeName(string userSid) => "RavionixAIGuard.LiveMode." + userSid;

    /// <summary>The session id is hashed at once and only the hash leaves the helper: enough to tell sessions apart.</summary>
    public static string HashSession(string sessionId) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionId)))[..16];

    /// <summary>The user's folder as %USERPROFILE%, only where the folder name ends, as in saved reports.</summary>
    public static string FoldProfile(string folder, string? profile)
    {
        ArgumentNullException.ThrowIfNull(folder);
        // Either slash: Claude Code may report C:/Users/me/… as well as C:\Users\me\….
        var home = profile?.TrimEnd('\\', '/').Replace('/', '\\');
        if (string.IsNullOrEmpty(home) || home.Length < 3 || !folder.Replace('/', '\\').StartsWith(home, StringComparison.OrdinalIgnoreCase)
            || (folder.Length > home.Length && folder[home.Length] is not ('\\' or '/')))
        {
            return folder;
        }

        return "%USERPROFILE%" + folder[home.Length..];
    }

    /// <summary>The message, capped field by field. Null fields are left out.</summary>
    public static byte[] Write(LiveModeMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteNumber("v", 1);
            Field(json, "e", message.Event, MaxEvent);
            Field(json, "m", message.Mode, MaxMode);
            Field(json, "s", message.Session, 16);
            Field(json, "f", message.Folder, MaxFolder);
            Field(json, "t", message.Tool, MaxTool);
            json.WriteEndObject();
        }

        return buffer.ToArray();
    }

    /// <summary>A message read strictly: size-capped, version 1, strings only, each within its cap. Anything else is null.</summary>
    public static LiveModeMessage? Read(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is 0 or > MaxMessageBytes)
        {
            return null;
        }

        try
        {
            var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = 2 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            string? e = null, m = null, s = null, f = null, t = null;
            var version = 0;
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var name = reader.GetString();
                if (!reader.Read())
                {
                    return null;
                }

                if (name == "v" && reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out var v))
                {
                    version = v;
                    continue;
                }

                if (reader.TokenType != JsonTokenType.String)
                {
                    return null;
                }

                var value = reader.GetString()!;
                switch (name)
                {
                    case "e" when value.Length <= MaxEvent: e = value; break;
                    case "m" when value.Length <= MaxMode: m = value; break;
                    case "s" when value.Length <= 16: s = value; break;
                    case "f" when value.Length <= MaxFolder: f = value; break;
                    case "t" when value.Length <= MaxTool: t = value; break;
                    default: return null;
                }
            }

            return version == 1 && reader.TokenType == JsonTokenType.EndObject && e is not null ? new LiveModeMessage(e, m, s, f, t) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void Field(Utf8JsonWriter json, string name, string? value, int max)
    {
        if (value is not null)
        {
            json.WriteString(name, value.Length <= max ? value : value[..max]);
        }
    }
}

/// <summary>What one hook call tells the app: the event, the mode, the hashed session, the folded folder, the tool name.</summary>
public sealed record LiveModeMessage(string Event, string? Mode, string? Session, string? Folder, string? Tool);
