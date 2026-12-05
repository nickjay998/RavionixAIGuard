using System.Text;
using Ravionix.AIGuard.Core.Findings;

namespace Ravionix.AIGuard.Fix;

/// <summary>Whether an insert adds a member to an object or an item to a list.</summary>
public enum InsertKind
{
    /// <summary><see cref="FixInsert.KeyPath"/> is the new member's own pointer.</summary>
    Member = 0,

    /// <summary><see cref="FixInsert.KeyPath"/> is the list's pointer; the item is appended.</summary>
    Item = 1,
}

/// <summary>One line a fix adds (F2). Missing parent objects and lists are created around it.</summary>
public sealed record FixInsert(InsertKind Kind, string KeyPath, string ValueJson, string Display);

/// <summary>
/// One list entry a fix removes (F9): its pointer (<c>/permissions/allow/3</c>) and, for people, the entry
/// masked, with the masked entries next to it for context. The entry's own text is never part of the plan: the
/// file's hash, checked before anything is written, says the entry at that pointer is the one the scan saw.
/// </summary>
public sealed record FixRemoval(string KeyPath, string Display)
{
    /// <summary>The masked entries just before it in the same list, nearest last.</summary>
    public IReadOnlyList<string> Before { get; init; } = [];

    /// <summary>The masked entries just after it in the same list, nearest first.</summary>
    public IReadOnlyList<string> After { get; init; } = [];
}

/// <summary>
/// One change in one Claude Code settings file (design note section 22): either one value swapped
/// (<see cref="OldJson"/> to <see cref="NewJson"/>), or lines added (<see cref="Inserts"/>, F2). Values are
/// JSON text (<c>"default"</c>, <c>false</c>, a deny rule) and are never secrets; the planner and the
/// writer both check that.
/// </summary>
public sealed record FixPlan
{
    public required string RuleId { get; init; }

    /// <summary>What the fix does, in plain words: "Make Claude Code ask first again".</summary>
    public required string Title { get; init; }

    public required string FilePath { get; init; }

    public required ConfigScope Scope { get; init; }

    /// <summary>RFC 6901 pointer to the value, e.g. /permissions/defaultMode.</summary>
    public required string KeyPath { get; init; }

    /// <summary>The setting's name for people: permissions.defaultMode.</summary>
    public required string SettingName { get; init; }

    /// <summary>For a swap: the value now. Empty for an insert.</summary>
    public string OldJson { get; init; } = string.Empty;

    /// <summary>For a swap: the value after. Empty for an insert.</summary>
    public string NewJson { get; init; } = string.Empty;

    /// <summary>For an insert: every line added, in order. Empty for a swap.</summary>
    public IReadOnlyList<FixInsert> Inserts { get; init; } = [];

    /// <summary>F9: list entries removed, each one by its pointer. Empty for a swap or an insert.</summary>
    public IReadOnlyList<FixRemoval> Removals { get; init; } = [];

    /// <summary>
    /// False when the removed entry holds a token or password (F9, the reviewer's ruling): the undo list never
    /// keeps a copy of it in any form, so the removal cannot be undone.
    /// </summary>
    public bool Undoable { get; init; } = true;

    /// <summary>
    /// F9: the same removal in the folder's copies and other places, each its own fix with its own undo record.
    /// The preview offers them behind "Also remove it from N copies", unticked.
    /// </summary>
    public IReadOnlyList<FixPlan> Copies { get; init; } = [];

    /// <summary>SHA-256 of the file as the scan read it. The fix is refused when the file differs.</summary>
    public required string ExpectedSha256 { get; init; }

    /// <summary>Things the user should know before saying yes: other files, restarts, launch flags.</summary>
    public IReadOnlyList<string> Notes { get; init; } = [];

    /// <summary>The before/after shown in the window and the confirm dialog.</summary>
    public string Preview
    {
        get
        {
            var text = new StringBuilder();
            text.Append("File: ").Append(FilePath).Append('\n');
            if (Removals.Count > 0)
            {
                text.Append("Removes:\n");
                foreach (var removal in Removals)
                {
                    text.Append("- ").Append(removal.Display).Append('\n');
                }
            }
            else if (Inserts.Count > 0)
            {
                text.Append("Adds:\n");
                foreach (var insert in Inserts)
                {
                    text.Append("+ ").Append(insert.Display).Append('\n');
                }
            }
            else
            {
                text.Append("Setting: ").Append(SettingName).Append('\n');
                text.Append("Now:   ").Append(OldJson).Append('\n');
                text.Append("After: ").Append(NewJson).Append('\n');
            }

            foreach (var note in Notes)
            {
                text.Append("- ").Append(note).Append('\n');
            }

            text.Append(Removals.Count > 0
                ? Undoable ? "Only these entries are removed; the rest of the file stays exactly as it is. You can undo it later." : "Only these entries are removed. This can't be undone."
                : Inserts.Count > 0
                ? "Only these lines are added; nothing already in the file changes. You can undo it later."
                : "Only this value changes; the rest of the file stays exactly as it is. You can undo it later.");
            return text.ToString();
        }
    }
}

/// <summary>
/// The fix for one report item. <see cref="Plan"/> is null when the item has no one-click fix here, and
/// <see cref="WhyNot"/> then says why and what to do instead.
/// </summary>
public sealed record FixOffer(FixPlan? Plan, string? WhyNot)
{
    public static FixOffer No(string why) => new(null, why);
}

public enum FixStatus
{
    Applied = 0,
    Undone = 1,

    /// <summary>A safety check said no. Nothing was written.</summary>
    Refused = 2,

    /// <summary>Something went wrong after the checks passed. The message says what state the file is in.</summary>
    Failed = 3,
}

public sealed record FixOutcome(FixStatus Status, string Message, FixRecord? Record = null)
{
    public bool Changed => Status is FixStatus.Applied or FixStatus.Undone;
}

/// <summary>
/// One applied fix, as kept in the undo journal: where, which value, the values before and after (or the
/// exact text added and where), and the file's hash before and after. No other part of the file is kept.
/// </summary>
public sealed record FixRecord(
    Guid Id,
    DateTimeOffset AppliedAt,
    string RuleId,
    string Title,
    string FilePath,
    string KeyPath,
    string SettingName,
    string OldJson,
    string NewJson,
    string Sha256Before,
    string Sha256After,
    DateTimeOffset? UndoneAt = null,
    IReadOnlyList<FixInsertion>? Inserted = null)
{
    public bool IsInsert => Inserted is { Count: > 0 };

    /// <summary>F9: a removal. <see cref="Removed"/> holds what was cut, unless it held a token.</summary>
    public bool IsRemoval { get; init; }

    /// <summary>F9: the bytes each removal cut and where, in the order cut; null for a token removal, which keeps nothing.</summary>
    public IReadOnlyList<FixInsertion>? Removed { get; init; }

    /// <summary>False for a token removal: it can't be undone, and History says so.</summary>
    public bool Undoable { get; init; } = true;
}
