using System.Globalization;
using System.Text.Json;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Fix;

/// <summary>
/// The undo list: %LOCALAPPDATA%\RavionixAIGuard\fixes.json. Each record holds where a fix was made, the
/// value before and after, and the file's hash before and after. Never a copy of the file, so a secret
/// elsewhere in a settings file can never end up here (hard rule 2). The file is ours, but it is read as
/// hostile input like everything else: size-capped, strictly typed, and a damaged file reads as empty.
/// </summary>
public sealed class FixJournal
{
    public const string FileName = "fixes.json";

    /// <summary>Older records are dropped past this many.</summary>
    public const int MaxRecords = 100;

    private const int MaxBytes = 256 * 1024;

    private readonly SafeFileReader _reader;

    public FixJournal(string path, SafeFileReader reader)
    {
        Path = path ?? throw new ArgumentNullException(nameof(path));
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
    }

    public string Path { get; }

    public static FixJournal ForUser(ScanEnvironment environment, SafeFileReader reader)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return new FixJournal(System.IO.Path.Combine(environment.LocalAppData, "RavionixAIGuard", FileName), reader);
    }

    /// <summary>Every record, newest last. A missing, damaged or oversized journal reads as empty.</summary>
    public IReadOnlyList<FixRecord> Load()
    {
        var read = _reader.ReadAll(Path, MaxBytes);
        if (!read.IsOk)
        {
            return [];
        }

        using var parsed = JsonInput.ParseObject(read.Content, maxDepth: 8);
        if (parsed.Status != JsonParseStatus.Ok || !parsed.Document!.RootElement.TryGetProperty("fixes", out var fixes) || fixes.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        return fixes.EnumerateArray().Select(Record).OfType<FixRecord>().TakeLast(MaxRecords).ToList();
    }

    internal void Save(IReadOnlyList<FixRecord> records)
    {
        var folder = System.IO.Path.GetDirectoryName(Path)!;
        Directory.CreateDirectory(folder);

        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            json.WriteStartObject();
            json.WriteNumber("version", 1);
            json.WriteStartArray("fixes");
            foreach (var r in records.TakeLast(MaxRecords))
            {
                json.WriteStartObject();
                json.WriteString("id", r.Id.ToString("D"));
                json.WriteString("appliedAt", r.AppliedAt.ToString("O", CultureInfo.InvariantCulture));
                json.WriteString("ruleId", r.RuleId);
                json.WriteString("title", r.Title);
                json.WriteString("file", r.FilePath);
                json.WriteString("pointer", r.KeyPath);
                json.WriteString("setting", r.SettingName);
                json.WriteString("old", r.OldJson);
                json.WriteString("new", r.NewJson);
                json.WriteString("sha256Before", r.Sha256Before);
                json.WriteString("sha256After", r.Sha256After);
                if (r.UndoneAt is { } undone)
                {
                    json.WriteString("undoneAt", undone.ToString("O", CultureInfo.InvariantCulture));
                }

                if (r.IsInsert)
                {
                    json.WriteStartArray("inserted");
                    foreach (var insertion in r.Inserted!)
                    {
                        json.WriteStartObject();
                        json.WriteNumber("offset", insertion.Offset);
                        json.WriteString("text", insertion.Text);
                        json.WriteEndObject();
                    }

                    json.WriteEndArray();
                }

                // F9: a removal keeps the bytes it cut, unless they held a token; then only "undoable": false.
                if (r.IsRemoval)
                {
                    json.WriteBoolean("removal", true);
                    json.WriteBoolean("undoable", r.Undoable && r.Removed is { Count: > 0 });
                    if (r.Undoable && r.Removed is { Count: > 0 } removed)
                    {
                        json.WriteStartArray("removed");
                        foreach (var cut in removed)
                        {
                            json.WriteStartObject();
                            json.WriteNumber("offset", cut.Offset);
                            json.WriteString("text", cut.Text);
                            json.WriteEndObject();
                        }

                        json.WriteEndArray();
                    }
                }

                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        // Written whole to a temp file, then moved over the old journal, so a crash never leaves half a file.
        var temp = Path + ".tmp";
        File.WriteAllBytes(temp, buffer.ToArray());
        File.Move(temp, Path, overwrite: true);
    }

    private static FixRecord? Record(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        string? Text(string name) => item.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        DateTimeOffset? When(string name) =>
            Text(name) is { } s && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var t) ? t : null;

        if (!Guid.TryParse(Text("id"), out var id) || When("appliedAt") is not { } applied
            || Text("ruleId") is not { } rule || Text("title") is not { } title || Text("file") is not { } file
            || Text("pointer") is not { } pointer || Text("setting") is not { } setting || Text("old") is not { } old
            || Text("new") is not { } @new || Text("sha256Before") is not { } before || Text("sha256After") is not { } after)
        {
            return null;
        }

        if (!Cuts(item, "inserted", out var inserted) || !Cuts(item, "removed", out var removed))
        {
            return null;
        }

        var removal = item.TryGetProperty("removal", out var flag) && flag.ValueKind == JsonValueKind.True;
        var undoable = !(item.TryGetProperty("undoable", out var can) && can.ValueKind == JsonValueKind.False);
        return new FixRecord(id, applied, rule, title, file, pointer, setting, old, @new, before, after, When("undoneAt"), inserted)
        {
            IsRemoval = removal,
            Removed = removal && undoable ? removed : null,
            Undoable = !removal || (undoable && removed is { Count: > 0 }),
        };
    }

    /// <summary>An optional list of offsets and texts; false when it is there but malformed.</summary>
    private static bool Cuts(JsonElement item, string name, out List<FixInsertion>? cuts)
    {
        cuts = null;
        if (!item.TryGetProperty(name, out var list))
        {
            return true;
        }

        if (list.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        cuts = [];
        foreach (var entry in list.EnumerateArray().Take(64))
        {
            if (entry.ValueKind != JsonValueKind.Object
                || !entry.TryGetProperty("offset", out var offset) || offset.ValueKind != JsonValueKind.Number || !offset.TryGetInt32(out var at) || at < 0
                || !entry.TryGetProperty("text", out var text) || text.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            cuts.Add(new FixInsertion(at, text.GetString()!));
        }

        return true;
    }
}
