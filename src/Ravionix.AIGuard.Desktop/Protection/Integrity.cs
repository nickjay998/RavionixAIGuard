using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Desktop.Protection;

/// <summary>The key AI Guard signs its own records with.</summary>
public interface IIntegrityKey
{
    byte[] Key();
}

/// <summary>
/// F11: 32 random bytes in %LOCALAPPDATA%\RavionixAIGuard\integrity.key, protected with DPAPI for this Windows user
/// (accepted by the reviewer here: it only detects casual or automated edits, and there is no secret behind it). Code
/// running as the same user can unprotect it, so this detects changes, it does not prevent them; the Protection panel
/// says so. A key that is missing or unreadable is made again, and every earlier signature then no longer matches,
/// which shows as a change.
/// </summary>
public sealed class DpapiIntegrityKey(string folder) : IIntegrityKey
{
    public const string FileName = "integrity.key";

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("RavionixAIGuard.Integrity.v1");

    private byte[]? _key;

    public byte[] Key()
    {
        if (_key is not null)
        {
            return _key;
        }

        var path = Path.Combine(folder, FileName);
        try
        {
            if (File.Exists(path) && new FileInfo(path).Length < 4096)
            {
                return _key = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            // Unreadable: made again below; the old signatures then show as changed.
        }

        _key = RandomNumberGenerator.GetBytes(32);
        Directory.CreateDirectory(folder);
        File.WriteAllBytes(path, ProtectedData.Protect(_key, Entropy, DataProtectionScope.CurrentUser));
        return _key;
    }
}

/// <summary>What a signature check found.</summary>
public enum IntegrityState
{
    /// <summary>The file matches its signature.</summary>
    Ok = 0,

    /// <summary>Never signed (the first run with F11): trusted once and signed.</summary>
    NotYetSigned = 1,

    /// <summary>The file, or some of its records, changed outside the app.</summary>
    Changed = 2,
}

/// <summary>The result of checking a file: its state, when it changed (when the file says), and the records affected.</summary>
public sealed record IntegrityCheck(IntegrityState State, DateTimeOffset? ChangedAt, IReadOnlySet<string> Affected)
{
    public static IntegrityCheck Ok { get; } = new(IntegrityState.Ok, null, new HashSet<string>(StringComparer.Ordinal));
}

/// <summary>
/// F11: signs AI Guard's own files with HMAC-SHA256 in a ".sig" beside each: one for the whole file and, for the undo
/// list, one per record, so a changed record can lose its Undo while the others keep theirs. Records the user has
/// reviewed after a change stay marked "untrusted" in the signature, so their Undo stays off.
/// </summary>
public sealed class Signer(IIntegrityKey key, SafeFileReader reader)
{
    public const string Suffix = ".sig";

    private const int MaxSigBytes = 512 * 1024;

    public string Mac(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(HMACSHA256.HashData(key.Key(), data));

    public string Mac(string text) => Mac(Encoding.UTF8.GetBytes(text));

    /// <summary>Signs the file as it is now, with each record's signature, keeping the given untrusted records.</summary>
    public void Sign(string path, IReadOnlyList<(string Id, string Canonical)> records, IEnumerable<string> untrusted)
    {
        ArgumentNullException.ThrowIfNull(records);
        var content = File.Exists(path) ? File.ReadAllBytes(path) : [];
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            json.WriteStartObject();
            json.WriteNumber("version", 1);
            json.WriteString("file", Mac(content));
            json.WriteStartObject("records");
            foreach (var (id, canonical) in records)
            {
                json.WriteString(id, Mac(canonical));
            }

            json.WriteEndObject();
            json.WriteStartArray("untrusted");
            foreach (var id in untrusted.Distinct(StringComparer.Ordinal))
            {
                json.WriteStringValue(id);
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + Suffix + ".tmp";
        File.WriteAllBytes(temp, buffer.ToArray());
        File.Move(temp, path + Suffix, overwrite: true);
    }

    /// <summary>
    /// Checks the file against its signature. A file with no signature yet is <see cref="IntegrityState.NotYetSigned"/>; a
    /// signature that is unreadable, or a file without one when one should exist, is a change.
    /// </summary>
    public IntegrityCheck Verify(string path, IReadOnlyList<(string Id, string Canonical)> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        var sig = reader.ReadAll(path + Suffix, MaxSigBytes);
        var exists = File.Exists(path);
        if (sig.Status == ReadStatus.NotFound)
        {
            return new IntegrityCheck(IntegrityState.NotYetSigned, null, new HashSet<string>(StringComparer.Ordinal));
        }

        DateTimeOffset? changedAt = exists ? new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero) : null;
        var all = records.Select(r => r.Id).ToHashSet(StringComparer.Ordinal);
        if (!sig.IsOk)
        {
            return new IntegrityCheck(IntegrityState.Changed, changedAt, all);
        }

        using var parsed = JsonInput.ParseObject(sig.Content, maxDepth: 4);
        if (parsed.Status != JsonParseStatus.Ok || !parsed.Document!.RootElement.TryGetProperty("file", out var file) || file.ValueKind != JsonValueKind.String)
        {
            return new IntegrityCheck(IntegrityState.Changed, changedAt, all);
        }

        var root = parsed.Document.RootElement;
        var untrusted = root.TryGetProperty("untrusted", out var u) && u.ValueKind == JsonValueKind.Array
            ? u.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToHashSet(StringComparer.Ordinal)
            : [];
        var content = exists ? File.ReadAllBytes(path) : [];
        if (string.Equals(file.GetString(), Mac(content), StringComparison.Ordinal))
        {
            return untrusted.Count == 0 ? IntegrityCheck.Ok : new IntegrityCheck(IntegrityState.Ok, null, untrusted);
        }

        // The file changed: which records no longer match, or were added, outside the app.
        var signed = root.TryGetProperty("records", out var r) && r.ValueKind == JsonValueKind.Object
            ? r.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.String).ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal)
            : [];
        var affected = records.Where(rec => !signed.TryGetValue(rec.Id, out var mac) || !string.Equals(mac, Mac(rec.Canonical), StringComparison.Ordinal))
            .Select(rec => rec.Id)
            .Concat(untrusted)
            .ToHashSet(StringComparer.Ordinal);
        return new IntegrityCheck(IntegrityState.Changed, changedAt, affected);
    }
}

/// <summary>F11: one undo record as signed text: every field undo relies on, nothing more.</summary>
public static class JournalText
{
    public static string Of(Ravionix.AIGuard.Fix.FixRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        static string Cuts(IReadOnlyList<Ravionix.AIGuard.Fix.FixInsertion>? cuts) =>
            cuts is null ? "-" : string.Join(";", cuts.Select(c => c.Offset.ToString(CultureInfo.InvariantCulture) + ":" + Convert.ToBase64String(Encoding.UTF8.GetBytes(c.Text))));
        return string.Join("|", record.Id.ToString("D"), record.RuleId, record.FilePath, record.KeyPath, record.SettingName, record.OldJson, record.NewJson,
            record.Sha256Before, record.Sha256After, record.UndoneAt?.ToString("O", CultureInfo.InvariantCulture) ?? "-",
            record.IsRemoval ? "removal" : "-", record.Undoable ? "undoable" : "final", Cuts(record.Inserted), Cuts(record.Removed));
    }
}

/// <summary>
/// F11: Watch's heartbeat, %LOCALAPPDATA%\RavionixAIGuard\heartbeat.json, signed: whether Watch was on, when AI Guard
/// was last alive (every minute while watching), and whether it stopped cleanly (the user's Quit, Watch off, or
/// Windows signing out). At the next start, "on, not clean" means it was stopped without the user closing it.
/// </summary>
public sealed class Heartbeat(string path, Signer signer, SafeFileReader reader)
{
    public const string FileName = "heartbeat.json";

    public string Path { get; } = path;

    public void Beat(bool watchOn, DateTimeOffset now) => Write(watchOn, now, clean: !watchOn);

    public void Stopped(DateTimeOffset now) => Write(false, now, clean: true);

    /// <summary>When Watch was stopped without the user closing it, or null; also whether the file itself was changed.</summary>
    public (DateTimeOffset? StoppedAt, bool Changed) Last()
    {
        var check = signer.Verify(Path, []);
        if (check.State == IntegrityState.Changed)
        {
            return (check.ChangedAt, true);
        }

        var read = reader.ReadAll(Path, 4096);
        if (!read.IsOk)
        {
            return (null, false);
        }

        using var parsed = JsonInput.ParseObject(read.Content, maxDepth: 3);
        if (parsed.Status != JsonParseStatus.Ok)
        {
            return (null, false);
        }

        var root = parsed.Document!.RootElement;
        var on = root.TryGetProperty("watchOn", out var w) && w.ValueKind == JsonValueKind.True;
        var clean = root.TryGetProperty("clean", out var c) && c.ValueKind == JsonValueKind.True;
        var alive = root.TryGetProperty("lastAlive", out var a) && a.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(a.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? at : (DateTimeOffset?)null;
        return (on && !clean ? alive : null, false);
    }

    private void Write(bool watchOn, DateTimeOffset now, bool clean)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        var json = $"{{\"version\":1,\"watchOn\":{(watchOn ? "true" : "false")},\"clean\":{(clean ? "true" : "false")},\"lastAlive\":\"{now.ToString("O", CultureInfo.InvariantCulture)}\"}}";
        var temp = Path + ".tmp";
        File.WriteAllText(temp, json);
        File.Move(temp, Path, overwrite: true);
        signer.Sign(Path, [], []);
    }
}
