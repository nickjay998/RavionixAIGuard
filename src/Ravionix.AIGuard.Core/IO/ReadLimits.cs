namespace Ravionix.AIGuard.Core.IO;

/// <summary>
/// Hard caps on how much hostile input the scanner will take in. A file's declared size is not a
/// promise, so every cap is checked against what is actually read.
/// </summary>
public sealed record ReadLimits
{
    /// <summary>Settings files, .mcp.json, managed files, registry JSON.</summary>
    public int MaxConfigBytes { get; init; } = 1024 * 1024;

    /// <summary>Markdown read for frontmatter only (skills, sub-agents): the prefix examined.</summary>
    public int MaxFrontmatterBytes { get; init; } = 64 * 1024;

    /// <summary>Files hashed for the inventory. Larger files are listed by size only.</summary>
    public long MaxHashBytes { get; init; } = 4 * 1024 * 1024;

    /// <summary>~/.claude.json is streamed, so it may be large; this bounds time, not memory.</summary>
    public long MaxGlobalConfigBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>Largest single JSON token the streaming reader will hold. Bounds memory.</summary>
    public int MaxJsonTokenBytes { get; init; } = 4 * 1024 * 1024;

    /// <summary>Largest single value the streaming reader extracts from ~/.claude.json.</summary>
    public int MaxExtractedValueBytes { get; init; } = 1024 * 1024;

    public int MaxJsonDepth { get; init; } = 64;

    /// <summary>Most items read from one list (rules, servers, hooks) before the rest is reported as truncated.</summary>
    public int MaxListItems { get; init; } = 10_000;

    public int MaxWalkDepth { get; init; } = 4;

    public int MaxWalkEntries { get; init; } = 5_000;

    public static ReadLimits Default { get; } = new();
}
