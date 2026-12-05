using System.Security.Cryptography;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.ClaudeCode;

public enum InventoryKind
{
    Skill = 0,
    Command = 1,
    SubAgent = 2,
    Rule = 3,
    InstructionFile = 4,
    Plugin = 5,
    OutputStyle = 6,
}

/// <summary>
/// One add-on or instruction file. Content is never shown: the inventory holds name, place, size and
/// a SHA-256 fingerprint (the v1.1 change-watch baseline), plus a few frontmatter fields for sub-agents.
/// </summary>
public sealed record InventoryItem(
    InventoryKind Kind,
    string Name,
    string Path,
    ConfigScope Scope,
    long Size,
    string? Sha256,
    IReadOnlyDictionary<string, string> Attributes,
    string? Project = null);

/// <summary>
/// Lists skills, commands, sub-agents, rules, output styles and instruction files.
/// Locations from https://code.claude.com/docs/en/skills, /sub-agents, /memory, /claude-directory
/// (checked 2026-10-08).
/// </summary>
public sealed class ClaudeInventoryCollector(SafeFileReader reader)
{
    private readonly SafeFileReader _reader = reader ?? throw new ArgumentNullException(nameof(reader));
    private readonly SafeDirectoryLister _lister = new(reader);

    public List<InventoryItem> Items { get; } = [];

    public List<SkippedEntry> Skipped { get; } = [];

    /// <summary>Collects add-ons from a ".claude"-style folder (the user folder, a project's .claude, the managed folder).</summary>
    public void CollectAddOns(string claudeFolder, ConfigScope scope, string? project)
    {
        CollectSkills(Path.Combine(claudeFolder, "skills"), scope, project);
        CollectMarkdown(Path.Combine(claudeFolder, "commands"), InventoryKind.Command, scope, project, depth: 2);
        CollectMarkdown(Path.Combine(claudeFolder, "agents"), InventoryKind.SubAgent, scope, project, depth: 1);
        CollectMarkdown(Path.Combine(claudeFolder, "rules"), InventoryKind.Rule, scope, project, depth: 2);
        CollectMarkdown(Path.Combine(claudeFolder, "output-styles"), InventoryKind.OutputStyle, scope, project, depth: 1);
    }

    public void CollectInstructionFile(string path, ConfigScope scope, string? project)
    {
        var probe = _reader.Probe(path);
        if (probe.Status == ReadStatus.NotFound)
        {
            return;
        }

        if (!probe.IsOk)
        {
            Skipped.Add(new SkippedEntry(probe.Path, probe.Status, probe.Detail));
            return;
        }

        Items.Add(new InventoryItem(InventoryKind.InstructionFile, System.IO.Path.GetFileName(probe.Path), probe.Path, scope, probe.Length, Hash(probe.Path, probe.Length), Empty, project));
    }

    public void CollectSkills(string skillsRoot, ConfigScope scope, string? project)
    {
        var walk = _lister.Walk(skillsRoot, maxDepth: 0);
        Skipped.AddRange(walk.Skipped);

        foreach (var folder in walk.Entries.Where(e => e.IsDirectory))
        {
            var skillFile = System.IO.Path.Combine(folder.FullPath, "SKILL.md");
            var prefix = _reader.ReadPrefix(skillFile, _reader.Limits.MaxFrontmatterBytes);
            if (prefix.Status == ReadStatus.NotFound)
            {
                continue;
            }

            if (!prefix.IsOk)
            {
                Skipped.Add(new SkippedEntry(prefix.Path, prefix.Status, prefix.Detail));
                continue;
            }

            var front = Frontmatter.Parse(prefix.Content.Span);
            var contents = _lister.Walk(folder.FullPath, maxDepth: 3);
            var attributes = Pick(front, "name", "allowed-tools", "model", "hooks");
            attributes["files"] = contents.Entries.Count(e => !e.IsDirectory).ToString(System.Globalization.CultureInfo.InvariantCulture);

            Items.Add(new InventoryItem(
                InventoryKind.Skill,
                DisplayText.Sanitize(folder.Name, 128),
                prefix.Path,
                scope,
                prefix.Length,
                Hash(prefix.Path, prefix.Length),
                attributes,
                project));
        }
    }

    private void CollectMarkdown(string root, InventoryKind kind, ConfigScope scope, string? project, int depth)
    {
        var walk = _lister.Walk(root, depth - 1);
        Skipped.AddRange(walk.Skipped);

        foreach (var file in walk.Entries.Where(e => !e.IsDirectory && e.Name.EndsWith(".md", StringComparison.OrdinalIgnoreCase)))
        {
            var attributes = new Dictionary<string, string>(StringComparer.Ordinal);
            if (kind == InventoryKind.SubAgent)
            {
                var prefix = _reader.ReadPrefix(file.FullPath, _reader.Limits.MaxFrontmatterBytes);
                if (!prefix.IsOk)
                {
                    Skipped.Add(new SkippedEntry(prefix.Path, prefix.Status, prefix.Detail));
                    continue;
                }

                attributes = Pick(Frontmatter.Parse(prefix.Content.Span), "name", "tools", "disallowedTools", "permissionMode", "model", "mcpServers", "hooks", "isolation");
            }

            Items.Add(new InventoryItem(
                kind,
                DisplayText.Sanitize(System.IO.Path.GetFileNameWithoutExtension(file.Name), 128),
                file.FullPath,
                scope,
                file.Length,
                Hash(file.FullPath, file.Length),
                attributes,
                project));
        }
    }

    private string? Hash(string path, long length)
    {
        if (length > _reader.Limits.MaxHashBytes)
        {
            return null;
        }

        var read = _reader.ReadAll(path, (int)Math.Min(_reader.Limits.MaxHashBytes, int.MaxValue));
        return read.IsOk ? Convert.ToHexStringLower(SHA256.HashData(read.Content.Span)) : null;
    }

    private static Dictionary<string, string> Pick(IReadOnlyDictionary<string, string> front, params string[] keys)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            if (front.TryGetValue(key, out var value))
            {
                result[key] = value;
            }
        }

        return result;
    }

    private static readonly IReadOnlyDictionary<string, string> Empty = new Dictionary<string, string>();
}
