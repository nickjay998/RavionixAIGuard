using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>Whether Watch mode could tell how a process was started.</summary>
public enum LaunchStatus
{
    /// <summary>Not an agent's program, not node.exe from a shell, or not in this user's session: not looked at.</summary>
    Skipped = 0,

    /// <summary>Looked at, and not an agent; the command line was dropped unread.</summary>
    NotAgent = 1,

    /// <summary>An agent, but its command line could not be read. The Watch panel says so.</summary>
    NotChecked = 2,

    /// <summary>An agent, and its launch flags were read.</summary>
    Read = 3,
}

/// <summary>What reading one new process gave: never its command line, only the agent and its flag names.</summary>
public sealed record LaunchRead(LaunchStatus Status, LaunchMode? Mode)
{
    /// <summary>F12: whether the agent runs as administrator (TokenElevation), read on the same handle.</summary>
    public Account.Elevation Elevation { get; init; }

    public static LaunchRead Skipped { get; } = new(LaunchStatus.Skipped, null);

    public static LaunchRead NotAgent { get; } = new(LaunchStatus.NotAgent, null);

    public static LaunchRead NotChecked { get; } = new(LaunchStatus.NotChecked, null);
}

/// <summary>Reads how one new process was started. The Native assembly implements it; tests use a fake.</summary>
public interface ILaunchReader
{
    LaunchRead Read(int processId, string image, string? parentImage);
}

/// <summary>
/// F10: which processes are new since the last look (a Toolhelp list every 5 s). The first look only learns what is
/// already running: agents started before Watch was on are not reported, and the Watch panel says so.
/// </summary>
public sealed class LaunchTracker
{
    private HashSet<int>? _seen;

    /// <summary>The processes in <paramref name="now"/> that were not there last time; empty on the first look.</summary>
    public IReadOnlyList<RunningProcess> New(IReadOnlyList<RunningProcess> now)
    {
        ArgumentNullException.ThrowIfNull(now);
        var ids = now.Select(p => p.ProcessId).ToHashSet();
        var fresh = _seen is null ? [] : now.Where(p => !_seen.Contains(p.ProcessId)).ToList();
        _seen = ids;
        return fresh;
    }

    /// <summary>
    /// A rise for each new agent started in full control, keyed by agent and flags so "Don't tell me about this
    /// again" covers that way of starting it.
    /// </summary>
    public static IReadOnlyList<RiskRise> Rises(IReadOnlyList<RunningProcess> fresh, IReadOnlyList<RunningProcess> all, ILaunchReader reader, out IReadOnlyList<string> unreadable)
    {
        ArgumentNullException.ThrowIfNull(fresh);
        ArgumentNullException.ThrowIfNull(all);
        ArgumentNullException.ThrowIfNull(reader);
        var byId = all.GroupBy(p => p.ProcessId).ToDictionary(g => g.Key, g => g.First());
        var rises = new List<RiskRise>();
        var missed = new List<string>();
        foreach (var process in fresh)
        {
            var parent = byId.TryGetValue(process.ParentProcessId, out var p) ? p.ImageName : null;
            var read = reader.Read(process.ProcessId, process.ImageName, parent);
            if (read.Status == LaunchStatus.NotChecked)
            {
                missed.Add(process.ImageName);
            }

            // F12: an agent started as administrator: every command it runs has administrator rights.
            if (read is { Status: LaunchStatus.Read, Mode: { } started } && read.Elevation is Account.Elevation.Elevated or Account.Elevation.ProbablyElevated)
            {
                var who = Agents.CrossAgentRules.Display(started.Agent);
                var likely = read.Elevation == Account.Elevation.ProbablyElevated ? " (Likely: its token could not be read, which is how an administrator process looks from here.)" : string.Empty;
                rises.Add(new RiskRise($"elevated|{started.Agent}", $"{who} was started as administrator", $"Every command it runs has administrator rights, not only yours.{likely}", AgentLevel.FullControl, null, null));
            }

            if (read is { Status: LaunchStatus.Read, Mode: { FullControl: true } mode })
            {
                var name = Agents.CrossAgentRules.Display(mode.Agent);
                var flags = string.Join(" ", mode.Flags);
                rises.Add(new RiskRise($"launch|{mode.Agent}|{flags}", $"{name} was started in Full control", $"It was started with {flags}, so it can act without asking you.", AgentLevel.FullControl, null, null));
            }
        }

        unreadable = missed;
        return rises;
    }
}
