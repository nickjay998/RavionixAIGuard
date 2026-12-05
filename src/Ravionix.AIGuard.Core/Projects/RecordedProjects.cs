using System.Text;
using System.Text.Json.Nodes;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Formats;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Projects;

/// <summary>
/// F25: a Quick scan's project folders, the ones the AI tools themselves record, with no drive search: the projects
/// in ~/.claude.json (read through <see cref="ClaudeGlobalConfigReader"/>'s key allow-list, so a project's prompt
/// history is skipped unread) and the [projects] table in Codex's config.toml. Each path is data, not an instruction:
/// it must be a full local path that the safe reader accepts as a folder (not a link, not on the never-read list, not
/// online-only).
/// </summary>
public static class RecordedProjects
{
    /// <summary>The recorded folders to scan, and the recorded folders the scope leaves out (network, device, cloud).</summary>
    public sealed record Result(ProjectSearchResult Search, IReadOnlyList<NotSearched> Left);

    public static Result Find(ScanEnvironment environment, SafeFileReader reader, ScanScope scope, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(reader);
        return Find(environment, reader, scope, root =>
        {
            var resolved = reader.Resolve(root, ignoreNeverRead: false, expectDirectory: true);
            return resolved.Failure is null ? resolved.FullPath : null;
        }, cancellationToken);
    }

    /// <summary>
    /// <paramref name="resolveFolder"/> turns a recorded path into the folder to scan, or null. It is never called for a
    /// path the scope leaves out: resolving a network path opens a connection, and a cloud one can download it.
    /// </summary>
    internal static Result Find(ScanEnvironment environment, SafeFileReader reader, ScanScope scope, Func<string, string?> resolveFolder, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(resolveFolder);

        var recorded = new List<string>();
        foreach (var path in new[] { Path.Combine(environment.UserProfile, ".claude.json"), Path.Combine(environment.ClaudeConfigDir, ".claude.json") }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            recorded.AddRange(ClaudeGlobalConfigReader.Read(path, reader, cancellationToken).Projects.Keys);
        }

        recorded.AddRange(Codex(Path.Combine(environment.CodexHome, "config.toml"), reader));

        var projects = new List<FoundProject>();
        var left = new List<NotSearched>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var drives = environment.SearchDrives;
        foreach (var root in recorded)
        {
            if (string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root) || IsDrive(root))
            {
                continue;
            }

            // Decided from the path alone, before anything touches it.
            if (scope.ReasonToLeave(root, drives, environment.CloudRoots) is { } why)
            {
                if (seen.Add(root))
                {
                    left.Add(new NotSearched(Findings.DisplayText.Sanitize(root, 1024), why));
                }

                continue;
            }

            if (resolveFolder(root) is { } folder && seen.Add(folder))
            {
                projects.Add(new FoundProject(folder, ProjectMarkers.None, string.Empty));
            }
        }

        return new Result(new ProjectSearchResult([.. projects.OrderBy(p => p.Root, StringComparer.OrdinalIgnoreCase)], [], []), left);
    }

    /// <summary>The keys of Codex's [projects] table. Only the table's names are used; nothing in it is kept.</summary>
    internal static IReadOnlyList<string> Codex(string path, SafeFileReader reader)
    {
        var read = reader.ReadAll(path, reader.Limits.MaxConfigBytes);
        if (!read.IsOk || !System.Text.Unicode.Utf8.IsValid(read.Content.Span))
        {
            return [];
        }

        try
        {
            return TomlReader.Parse(Encoding.UTF8.GetString(read.Content.Span), reader.Limits.MaxJsonDepth / 2)["projects"] is JsonObject projects
                ? [.. projects.Select(p => p.Key.Trim()).Take(reader.Limits.MaxListItems)]
                : [];
        }
        catch (ConfigFormatException)
        {
            // A damaged file is reported by the Codex check; here it simply records no projects.
            return [];
        }
    }

    /// <summary>A whole drive is not a project. (The profile is: Claude Code's scanner reads only its settings.local.json.)</summary>
    private static bool IsDrive(string root) => root.TrimEnd('\\', '/').Length <= 2;
}
