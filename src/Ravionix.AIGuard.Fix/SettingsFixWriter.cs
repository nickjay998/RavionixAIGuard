using System.Security.Cryptography;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Fix;

/// <summary>
/// Applies and undoes fixes in Claude Code settings files (design note section 22): one value swapped, or
/// lines added by <see cref="JsonInserter"/> (F2: A3 and A4 inserts, the hardening profile). This is the
/// only code in the product that writes to a file the scanner reads, and it refuses whenever in doubt:
/// <list type="number">
/// <item>The target must be ~/.claude/settings.json or a project's .claude/settings.local.json.</item>
/// <item>It is read through <see cref="SafeFileReader"/> (no links, no network paths, size cap) and its
/// SHA-256 must match the scan's. It must not be read-only.</item>
/// <item>The file must be strict JSON with no duplicate keys or unreadable parts, and the value at the
/// pointer must still be the one the scan saw.</item>
/// <item>Only that value's bytes are replaced, or only the new lines are added. The result is parsed again
/// and must hold every change with no new problems, before anything is written.</item>
/// <item>The new bytes go to a temp file beside the target, then <see cref="File.Replace(string, string, string?)"/>
/// swaps it in, which keeps the target's permissions. If Claude Code holds the file, nothing changes and
/// the user is asked to close it.</item>
/// </list>
/// The undo journal gets the record before the swap and loses it again if the swap fails. Undo swaps the
/// value back or cuts out exactly the added bytes, newest first, and only from the file as the fix left it.
/// </summary>
public sealed class SettingsFixWriter
{
    public const string TempSuffix = ".aiguard-tmp";

    public const string InUseMessage = "Claude Code (or another program) is using this file. Close Claude Code and try again. Nothing was changed.";

    private static readonly DiagnosticKind[] Blocking = [DiagnosticKind.DuplicateKey, DiagnosticKind.Truncated, DiagnosticKind.InvisibleCharacters, DiagnosticKind.WrongType];

    private readonly ScanEnvironment _environment;
    private readonly SafeFileReader _reader;
    private readonly FixJournal _journal;
    private readonly TimeProvider _time;

    public SettingsFixWriter(ScanEnvironment environment, FixJournal journal, TimeProvider time)
    {
        _environment = environment ?? throw new ArgumentNullException(nameof(environment));
        _journal = journal ?? throw new ArgumentNullException(nameof(journal));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _reader = new SafeFileReader(new NeverReadPolicy(environment), ReadLimits.Default);
    }

    public FixJournal Journal => _journal;

    /// <summary>Applies a planned fix: one value swapped, or lines added. Every refusal leaves the file untouched.</summary>
    public FixOutcome Apply(FixPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);

        if (FixSecrets.AnyIn([plan.KeyPath, plan.OldJson, plan.NewJson, plan.SettingName, .. plan.Inserts.SelectMany(i => new[] { i.KeyPath, i.ValueJson }), .. plan.Removals.Select(r => r.KeyPath)]))
        {
            return Refused("This value looks like it holds a key, so the app will not store it in its undo list. Nothing was changed.");
        }

        // F9: a project's shared settings.json (often in git) only ever loses an entry; nothing is added or swapped there.
        if (plan.Removals.Count == 0 && IsAllowedTarget(plan.FilePath) && !string.Equals(plan.FilePath, UserSettingsPath, StringComparison.OrdinalIgnoreCase)
            && string.Equals(Path.GetFileName(plan.FilePath), "settings.json", StringComparison.OrdinalIgnoreCase))
        {
            return Refused("The app only changes your Claude Code settings file or a project's local settings file. Nothing was changed.");
        }

        if (plan.Inserts.Count == 0 && plan.Removals.Count == 0 && (plan.OldJson.Length == 0 || plan.NewJson.Length == 0))
        {
            return Refused("The fix does not say what to change. Nothing was changed.");
        }

        var inserted = new List<FixInsertion>();
        var removed = new List<FixInsertion>();
        var record = new FixRecord(Guid.NewGuid(), _time.GetUtcNow(), plan.RuleId, plan.Title, plan.FilePath, plan.KeyPath, plan.SettingName, plan.OldJson, plan.NewJson, plan.ExpectedSha256, string.Empty)
        {
            IsRemoval = plan.Removals.Count > 0,
            Undoable = plan.Removals.Count == 0 || plan.Undoable,
        };
        const string Changed = "The file has changed since the scan. Scan again, then try the fix. Nothing was changed.";

        var outcome = Change(
            plan.FilePath,
            plan.ExpectedSha256,
            Changed,
            transform: plan.Removals.Count > 0
                ? original => RemoveEntries(original, plan.Removals, removed, plan.Undoable)
                : plan.Inserts.Count > 0
                ? original => AddLines(original, plan.Inserts, inserted)
                : original => SwapValue(original, plan.KeyPath, plan.OldJson, plan.NewJson, Changed),
            onReady: after =>
            {
                // A token removal keeps nothing of what it cut (F9): no bytes, no offsets.
                record = record with
                {
                    Sha256After = after,
                    Inserted = inserted.Count > 0 ? inserted : null,
                    Removed = record.IsRemoval && record.Undoable ? removed : null,
                };
                _journal.Save([.. _journal.Load(), record]);
            },
            onSwapFailed: () => _journal.Save(_journal.Load().Where(r => r.Id != record.Id).ToList()));

        return outcome ?? new FixOutcome(FixStatus.Applied, record.Undoable
            ? $"Done: {plan.Title}. Scan again to confirm. You can undo it from the list of fixes."
            : $"Done: {plan.Title}. Scan again to confirm. This one can't be undone.", record);
    }

    /// <summary>Undoes a journalled fix, only if the file is exactly as the fix left it.</summary>
    public FixOutcome Undo(Guid id)
    {
        var record = _journal.Load().FirstOrDefault(r => r.Id == id);
        if (record is null)
        {
            return Refused("That fix is not in the undo list any more.");
        }

        if (record.UndoneAt is not null)
        {
            return Refused("That fix was already undone.");
        }

        if (record.IsRemoval && (!record.Undoable || record.Removed is not { Count: > 0 }))
        {
            return Refused("This removal held a token or password, so it can't be undone: the app kept no copy of it. Claude Code will ask you again the next time this command runs.");
        }

        var changed = record.IsRemoval
            ? $"The file has changed since this fix, so it was not undone. To undo it by hand, add {record.SettingName} back in {record.FilePath}."
            : record.IsInsert
            ? $"The file has changed since this fix, so it was not undone. To undo it by hand, remove what the fix added to {record.FilePath}: {string.Join("; ", record.Inserted!.Select(i => i.Text.Trim().TrimStart(',').Trim()))}"
            : $"The file has changed since this fix, so it was not undone. To undo it by hand, set {record.SettingName} back to {record.OldJson} in {record.FilePath}.";

        var outcome = Change(
            record.FilePath,
            record.Sha256After,
            changed,
            transform: record.IsRemoval
                ? current => RestoreEntries(current, record.Removed!)
                : record.IsInsert
                ? current => RemoveLines(current, record.Inserted!)
                : current => SwapValue(current, record.KeyPath, record.NewJson, record.OldJson, changed),
            onReady: _ => { },
            onSwapFailed: () => { });

        if (outcome is not null)
        {
            return outcome;
        }

        var undone = record with { UndoneAt = _time.GetUtcNow() };
        _journal.Save(_journal.Load().Select(r => r.Id == id ? undone : r).ToList());
        return new FixOutcome(FixStatus.Undone, record.IsRemoval
            ? $"Undone: {record.Title}. The entry is back where it was."
            : record.IsInsert
            ? $"Undone: {record.Title}. The added lines were removed."
            : $"Undone: {record.Title}. {record.SettingName} is {record.OldJson} again.", undone);
    }

    /// <summary>Fixes that can still be undone, newest first.</summary>
    public IReadOnlyList<FixRecord> Undoable() => _journal.Load().Where(r => r.UndoneAt is null).Reverse().ToList();

    /// <summary>Removes temp files a crash may have left beside settings files this app changed.</summary>
    public void CleanUpLeftovers()
    {
        var targets = _journal.Load().Select(r => r.FilePath).Append(UserSettingsPath).Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets.Where(IsAllowedTarget))
        {
            DeleteTemp(target + TempSuffix);
        }
    }

    private string UserSettingsPath => Path.GetFullPath(Path.Combine(_environment.ClaudeConfigDir, "settings.json"));

    /// <summary>
    /// The only files a fix may ever write: the user's settings, and a project's .claude\settings.local.json or
    /// (F9, removals only by the planner) its shared .claude\settings.json.
    /// </summary>
    internal bool IsAllowedTarget(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || path.IndexOf(':', 2) >= 0)
        {
            return false;
        }

        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (!string.Equals(full, path, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.Equals(full, UserSettingsPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return Path.GetFileName(full) is { } name
            && (string.Equals(name, "settings.local.json", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "settings.json", StringComparison.OrdinalIgnoreCase))
            && string.Equals(Path.GetFileName(Path.GetDirectoryName(full)), ".claude", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The shared path for apply and undo. Null on success, otherwise the outcome to report.</summary>
    private FixOutcome? Change(string path, string expectedSha256, string changedMessage, Func<byte[], (byte[]? Result, string? Refusal)> transform, Action<string> onReady, Action onSwapFailed)
    {
        try
        {
            return ChangeChecked(path, expectedSha256, changedMessage, transform, onReady, onSwapFailed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Fixed text only: an exception message can quote a path or content.
            return new FixOutcome(FixStatus.Failed, $"The fix stopped unexpectedly ({ex.GetType().Name}). Scan again to see the file's state.");
        }
    }

    private FixOutcome? ChangeChecked(string path, string expectedSha256, string changedMessage, Func<byte[], (byte[]? Result, string? Refusal)> transform, Action<string> onReady, Action onSwapFailed)
    {
        if (!IsAllowedTarget(path))
        {
            return Refused("The app only changes your Claude Code settings file or a project's local settings file. Nothing was changed.");
        }

        var read = _reader.ReadAll(path, _reader.Limits.MaxConfigBytes);
        if (!read.IsOk)
        {
            return Refused(read.Status switch
            {
                ReadStatus.ReparsePoint => "The file, or a folder above it, is a link, so the app will not write to it. Nothing was changed.",
                ReadStatus.Locked => InUseMessage,
                ReadStatus.NotFound => "The file is not there any more. Scan again. Nothing was changed.",
                ReadStatus.TooLarge => "The file is larger than the app reads, so it will not change it. Nothing was changed.",
                _ => "The file could not be read, so the app will not change it. Nothing was changed.",
            });
        }

        var original = read.Content.ToArray();
        if (!string.Equals(Sha256(original), expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return Refused(changedMessage);
        }

        if (File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly))
        {
            return Refused("The file is marked read-only, so the app will not change it. Nothing was changed.");
        }

        if (Problem(original) is { } before)
        {
            return Refused(before + " Nothing was changed.");
        }

        var (updated, refusal) = transform(original);
        if (updated is null)
        {
            return Refused(refusal == changedMessage ? changedMessage : (refusal ?? "The change could not be made.") + " Nothing was changed.");
        }

        if (Problem(updated) is not null)
        {
            return Refused("The changed file did not check out, so it was not written. Nothing was changed.");
        }

        var after = Sha256(updated);
        onReady(after);

        var swap = Swap(path, updated);
        if (swap is not null)
        {
            onSwapFailed();
            return swap;
        }

        var confirm = _reader.ReadAll(path, _reader.Limits.MaxConfigBytes);
        return confirm.IsOk && string.Equals(Sha256(confirm.Content.ToArray()), after, StringComparison.Ordinal)
            ? null
            : new FixOutcome(FixStatus.Failed, "The change was written but could not be confirmed. Scan again to see the file's state.");
    }

    /// <summary>Replaces one value, only if it is still the value the scan saw.</summary>
    private static (byte[]? Result, string? Refusal) SwapValue(byte[] original, string keyPath, string oldJson, string newJson, string changedMessage)
    {
        var span = JsonValueLocator.Find(original, keyPath, out var refusal);
        if (span is not { } at)
        {
            return (null, refusal ?? "The setting could not be found.");
        }

        if (!JsonValueLocator.SameValue(original.AsSpan(at.Start, at.Length), oldJson))
        {
            return (null, changedMessage);
        }

        var updated = JsonValueLocator.Splice(original, at, newJson);
        var check = JsonValueLocator.Find(updated, keyPath, out _);
        return check is { } now && JsonValueLocator.SameValue(updated.AsSpan(now.Start, now.Length), newJson)
            ? (updated, null)
            : (null, "The changed file did not check out, so it was not written.");
    }

    /// <summary>Adds every line in order, recording exactly what went where; then checks each is there.</summary>
    private static (byte[]? Result, string? Refusal) AddLines(byte[] original, IReadOnlyList<FixInsert> inserts, List<FixInsertion> done)
    {
        done.Clear();
        var current = original;
        foreach (var insert in inserts)
        {
            var (result, insertion, refusal) = insert.Kind == InsertKind.Member
                ? JsonInserter.AddMember(current, insert.KeyPath, insert.ValueJson)
                : JsonInserter.AddItem(current, insert.KeyPath, insert.ValueJson);
            if (result is null)
            {
                done.Clear();
                return (null, refusal);
            }

            current = result;
            done.Add(insertion!);
        }

        foreach (var insert in inserts)
        {
            var present = insert.Kind == InsertKind.Member
                ? JsonValueLocator.Find(current, insert.KeyPath, out _) is { } at && JsonValueLocator.SameValue(current.AsSpan(at.Start, at.Length), insert.ValueJson)
                : JsonInserter.Container(current, insert.KeyPath, out _, out _) is { IsObject: false } list && list.Items.Any(i => JsonValueLocator.SameValue(current.AsSpan(i.Start, i.Length), insert.ValueJson));
            if (!present)
            {
                done.Clear();
                return (null, "The changed file did not check out, so it was not written.");
            }
        }

        return (current, null);
    }

    /// <summary>
    /// F9: cuts each entry out of its list, the highest index in a list first so the others keep their pointers,
    /// recording exactly what went where. An undoable removal must not cut anything that looks like a key: the cut
    /// bytes go to the undo list. Every list must end up exactly that many entries shorter.
    /// </summary>
    private static (byte[]? Result, string? Refusal) RemoveEntries(byte[] original, IReadOnlyList<FixRemoval> removals, List<FixInsertion> done, bool undoable)
    {
        done.Clear();
        var parsed = new List<(string List, int Index)>();
        foreach (var removal in removals)
        {
            var segments = JsonValueLocator.Segments(removal.KeyPath);
            if (segments is not { Count: >= 2 } || !int.TryParse(segments[^1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var index))
            {
                return (null, "The entry's location is not valid.");
            }

            parsed.Add((JsonPointer.Of([.. segments.Take(segments.Count - 1)]), index));
        }

        if (parsed.Distinct().Count() != parsed.Count)
        {
            return (null, "The fix names the same entry twice.");
        }

        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var list in parsed.Select(p => p.List).Distinct(StringComparer.Ordinal))
        {
            if (JsonInserter.Container(original, list, out var refusal, out _) is not { IsObject: false } container)
            {
                return (null, refusal ?? "The setting is not a list.");
            }

            counts[list] = container.Items.Count;
        }

        var current = original;
        foreach (var (list, index) in parsed.OrderBy(p => p.List, StringComparer.Ordinal).ThenByDescending(p => p.Index))
        {
            var (result, cut, refusal) = JsonInserter.RemoveItem(current, list + "/" + index.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (result is null)
            {
                done.Clear();
                return (null, refusal);
            }

            current = result;
            done.Add(cut!);
        }

        if (undoable && FixSecrets.AnyIn([.. done.Select(d => d.Text)]))
        {
            done.Clear();
            return (null, "This entry holds what looks like a token, and the app never keeps a copy of one. Scan again to get the right fix.");
        }

        foreach (var (list, before) in counts)
        {
            var removedHere = parsed.Count(p => p.List == list);
            if (JsonInserter.Container(current, list, out _, out _) is not { IsObject: false } after || after.Items.Count != before - removedHere)
            {
                done.Clear();
                return (null, "The changed file did not check out, so it was not written.");
            }
        }

        return (current, null);
    }

    /// <summary>Puts removed entries back, the last cut first, so each lands exactly where it was.</summary>
    private static (byte[]? Result, string? Refusal) RestoreEntries(byte[] current, IReadOnlyList<FixInsertion> removed)
    {
        foreach (var cut in removed.Reverse())
        {
            var (result, refusal) = JsonInserter.Restore(current, cut);
            if (result is null)
            {
                return (null, refusal);
            }

            current = result;
        }

        return (current, null);
    }

    /// <summary>Removes what a fix added, newest first, each only if its bytes are exactly where they were put.</summary>
    private static (byte[]? Result, string? Refusal) RemoveLines(byte[] current, IReadOnlyList<FixInsertion> inserted)
    {
        foreach (var insertion in inserted.Reverse())
        {
            var (result, refusal) = JsonInserter.Remove(current, insertion);
            if (result is null)
            {
                return (null, refusal);
            }

            current = result;
        }

        return (current, null);
    }

    /// <summary>Why a settings file must not be edited, or null. The same parser and limits as the scan.</summary>
    private string? Problem(byte[] content)
    {
        using var parsed = JsonInput.ParseObject(content, _reader.Limits.MaxJsonDepth);
        if (parsed.Status != JsonParseStatus.Ok)
        {
            return "The file is not strict JSON, which Claude Code requires, so the app will not change it.";
        }

        var doc = ClaudeSettingsParser.Parse(parsed.Document!.RootElement, new SettingsSource(ConfigScope.User, string.Empty), _reader.Limits.MaxListItems);
        return doc.Diagnostics.Any(d => Blocking.Contains(d.Kind))
            ? "A setting appears more than once, or part of the file could not be read cleanly, so the app will not change it."
            : null;
    }

    /// <summary>Writes the new bytes beside the target and swaps them in. Null on success.</summary>
    private static FixOutcome? Swap(string target, byte[] content)
    {
        var temp = target + TempSuffix;
        try
        {
            if (!DeleteTemp(temp))
            {
                return Refused("A leftover file beside the settings file could not be cleared, so nothing was changed.");
            }

            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }

            File.Replace(temp, target, destinationBackupFileName: null);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // If Windows renamed the target away but could not move the new file in, put the new file in
            // place rather than leave no settings file at all.
            if (!File.Exists(target) && File.Exists(temp))
            {
                try
                {
                    File.Move(temp, target);
                    return null;
                }
                catch (IOException)
                {
                    return new FixOutcome(FixStatus.Failed, $"Windows could not finish replacing the file. The changed settings are in {temp}; rename it to {Path.GetFileName(target)}.");
                }
            }

            DeleteTemp(temp);
            return ex is IOException io && IsInUse(io)
                ? Refused(InUseMessage)
                : Refused("Windows did not allow the change. Nothing was changed.");
        }
    }

    /// <summary>Sharing and lock violations, and ReplaceFile's "could not remove the file it replaces".</summary>
    private static bool IsInUse(IOException ex) => (ex.HResult & 0xFFFF) is 32 or 33 or 1175;

    private static bool DeleteTemp(string temp)
    {
        try
        {
            var info = new FileInfo(temp);
            if (!info.Exists)
            {
                return true;
            }

            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return false;
            }

            info.Delete();
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string Sha256(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

    private static FixOutcome Refused(string message) => new(FixStatus.Refused, message);
}
