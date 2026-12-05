using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Processes;

/// <summary>
/// One process from a point-in-time snapshot. Only the image name, ids and (when Windows lets an
/// unelevated user ask) the image path. No command line, no memory, no handles to anything else.
/// </summary>
public sealed record RunningProcess(int ProcessId, int ParentProcessId, string ImageName, string? ImagePath);

/// <summary>
/// Lists running processes, read-only. The real implementation lives in Ravionix.AIGuard.Native and
/// uses Toolhelp snapshots plus PROCESS_QUERY_LIMITED_INFORMATION; it cannot start, stop, inject into
/// or read the memory of any process. Core depends only on this interface.
/// </summary>
public interface IProcessSnapshot
{
    IReadOnlyList<RunningProcess> Capture();
}

/// <summary>Used when no snapshot is available (tests, non-Windows): nothing is running.</summary>
public sealed class NoProcessSnapshot : IProcessSnapshot
{
    public IReadOnlyList<RunningProcess> Capture() => [];
}

/// <summary>
/// Matches snapshot entries to agents by image name and, where names collide, by install path.
/// No vendor documents its process names, so every match is inferred (project research §"Where the
/// data lives"); the report says so.
/// </summary>
public static class RunningAgents
{
    public static IReadOnlyList<RunningProcess> Match(AgentKind agent, IReadOnlyList<RunningProcess> processes, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(processes);
        ArgumentNullException.ThrowIfNull(environment);

        return processes.Where(p => Classify(p, environment) == agent).ToList();
    }

    public static AgentKind? Classify(RunningProcess process, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(environment);

        var name = process.ImageName.ToLowerInvariant();
        var path = process.ImagePath ?? string.Empty;

        return name switch
        {
            // claude.exe is both Claude Code (native launcher) and Claude Desktop; the path decides.
            "claude.exe" when IsUnder(path, Path.Combine(environment.UserProfile, ".local")) => AgentKind.ClaudeCode,
            "claude.exe" => AgentKind.ClaudeDesktop,
            "cursor.exe" => AgentKind.Cursor,
            "code.exe" or "code - insiders.exe" => AgentKind.VsCodeCopilot,
            "codex.exe" => AgentKind.Codex,
            "windsurf.exe" or "devin.exe" => AgentKind.Windsurf,
            "copilot.exe" => AgentKind.CopilotCli,
            "gemini.exe" => AgentKind.GeminiCli,
            _ => null,
        };
    }

    private static bool IsUnder(string path, string folder) =>
        path.Length > 0 && path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
}
