using System.Globalization;
using System.IO;
using System.Text.Json;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Desktop.Agreement;

/// <summary>
/// F15: whether the user agreed to the first-run terms, in %LOCALAPPDATA%\RavionixAIGuard\agreement.json: the version
/// of the text they agreed to and when. Nothing else, and nothing about the PC. The file is ours but read as hostile
/// input: size-capped and strictly typed; a missing, damaged or older record means the terms are shown again.
/// Nothing is written when the user quits instead.
/// </summary>
public sealed class AgreementStore(string path, SafeFileReader reader)
{
    public const string FileName = "agreement.json";

    private const int MaxBytes = 4 * 1024;

    public string Path { get; } = path;

    /// <summary>The agreement on record, or null when there is none the app can trust.</summary>
    public AgreementRecord? Load()
    {
        var read = reader.ReadAll(Path, MaxBytes);
        if (!read.IsOk)
        {
            return null;
        }

        using var parsed = JsonInput.ParseObject(read.Content, maxDepth: 2);
        if (parsed.Status != JsonParseStatus.Ok)
        {
            return null;
        }

        var root = parsed.Document!.RootElement;
        if (root.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var version) && version > 0
            && root.TryGetProperty("acceptedAt", out var a) && a.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(a.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at))
        {
            return new AgreementRecord(version, at);
        }

        return null;
    }

    /// <summary>True when the user agreed to this version of the text (or a later one, from a newer build).</summary>
    public bool HasAgreed(int version) => Load() is { } record && record.Version >= version;

    public void Save(AgreementRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);

        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            json.WriteStartObject();
            json.WriteNumber("version", record.Version);
            json.WriteString("acceptedAt", record.AcceptedAt.ToString("O", CultureInfo.InvariantCulture));
            json.WriteEndObject();
        }

        // Whole, to a temp file, then moved over the old one, so a crash never leaves half a file.
        var temp = Path + ".tmp";
        File.WriteAllBytes(temp, buffer.ToArray());
        File.Move(temp, Path, overwrite: true);
    }
}

/// <summary>The version of the first-run text the user agreed to, and when (UTC).</summary>
public sealed record AgreementRecord(int Version, DateTimeOffset AcceptedAt);
