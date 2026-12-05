using System.Security.AccessControl;
using System.Security.Claims;
using System.Security.Principal;
using Ravionix.AIGuard.Core.Account;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Core.Watch;

namespace Ravionix.AIGuard.Native;

/// <summary>
/// F12: the Windows account on this PC, read only. No new native function beyond the approved elevation query:
/// <list type="bullet">
/// <item>Administrator: this user's token holds the Administrators group (S-1-5-32-544), as a group when elevated or
/// as a deny-only SID when UAC filters it, which is how a non-elevated administrator looks.</item>
/// <item>UAC and the RUNASADMIN compatibility flags: registry values, read-only (<see cref="AccountRules"/>).</item>
/// <item>Folders every account can change: the fixed drives' roots and the top-level folders on the Windows drive
/// (not Windows, Program Files, ProgramData or Users), each folder's own access rules read through
/// DirectorySecurity, looking for Authenticated Users, Users or Everyone allowed to write. Links are not followed.</item>
/// <item>Agents running as administrator: the launch reader's processes (same session, agents only), with the
/// approved TokenElevation query.</item>
/// </list>
/// </summary>
public sealed class WindowsAccountProbe(ScanEnvironment environment, IPolicyRegistry registry, ILaunchReader launches) : IAccountProbe
{
    /// <summary>More folders than this are not checked.</summary>
    public const int MaxFolders = 300;

    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    private static readonly (SecurityIdentifier Sid, string Name)[] EveryAccount =
    [
        (new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), "Authenticated Users"),
        (new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), "Users"),
        (new SecurityIdentifier(WellKnownSidType.WorldSid, null), "Everyone"),
    ];

    /// <summary>Top-level folders on the Windows drive that belong to Windows and installed programs, not the user.</summary>
    private static readonly HashSet<string> SystemFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "Program Files", "Program Files (x86)", "ProgramData", "Users", "$Recycle.Bin", "System Volume Information", "Recovery",
        "Documents and Settings", "$WinREAgent", "Config.Msi", "PerfLogs", "$SysReset", "$Windows.~BT", "$Windows.~WS", "OneDriveTemp",
    };

    /// <summary>
    /// Changing files: write data, or generic write or all. Create-folders alone (AppendData, which every Windows
    /// drive root grants Authenticated Users) is not counted: it adds folders but changes no file.
    /// </summary>
    private static bool ChangesFiles(FileSystemRights rights) =>
        (rights & FileSystemRights.WriteData) != 0 || ((int)rights & (GenericWrite | GenericAll)) != 0;

    private const int GenericWrite = 0x40000000;
    private const int GenericAll = 0x10000000;

    public AccountFacts Read(IReadOnlyList<RunningProcess> processes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(processes);
        var notChecked = new List<string>();

        string user;
        bool? admin;
        using (var identity = WindowsIdentity.GetCurrent())
        {
            user = identity.Name;
            admin = identity.Groups?.Any(g => g.Equals(Administrators)) == true
                || identity.Claims.Any(c => c.Type == ClaimTypes.DenyOnlySid && string.Equals(c.Value, Administrators.Value, StringComparison.OrdinalIgnoreCase));
        }

        var links = new List<FolderLink>();
        var folders = OpenFolders(notChecked, links, cancellationToken);
        var elevated = Elevated(processes);
        return new AccountFacts(user, admin, AccountRules.ReadUac(registry), AccountRules.ReadRunAsAdmin(registry), folders, elevated)
        {
            NotChecked = notChecked,
            Links = links,
            WindowsDrive = Path.GetPathRoot(environment.WindowsDirectory) is { Length: > 0 } drive ? drive : @"C:\",
        };
    }

    private List<ElevatedAgent> Elevated(IReadOnlyList<RunningProcess> processes)
    {
        var byId = processes.GroupBy(p => p.ProcessId).ToDictionary(g => g.Key, g => g.First());
        var found = new List<ElevatedAgent>();
        foreach (var process in processes)
        {
            var parent = byId.TryGetValue(process.ParentProcessId, out var p) ? p.ImageName : null;
            var read = launches.Read(process.ProcessId, process.ImageName, parent);
            if (read is { Status: LaunchStatus.Read, Mode: { } mode } && read.Elevation is Elevation.Elevated or Elevation.ProbablyElevated)
            {
                found.Add(new ElevatedAgent(mode.Agent, process.ImagePath ?? process.ImageName, process.ProcessId, read.Elevation == Elevation.ProbablyElevated));
            }
        }

        return found;
    }

    private List<OpenFolder> OpenFolders(List<string> notChecked, List<FolderLink> links, CancellationToken cancellationToken)
    {
        var candidates = new List<string>(environment.FixedDrives);
        var windowsDrive = Path.GetPathRoot(environment.WindowsDirectory);
        if (!string.IsNullOrEmpty(windowsDrive))
        {
            try
            {
                foreach (var folder in new DirectoryInfo(windowsDrive).EnumerateDirectories("*", new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = false }))
                {
                    if (SystemFolders.Contains(folder.Name) || (folder.Attributes.HasFlag(FileAttributes.Hidden) && folder.Attributes.HasFlag(FileAttributes.System)))
                    {
                        continue;
                    }

                    if (folder.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        // Not followed. Where a junction or symbolic link points is read from the link itself.
                        if (LinkOf(folder) is { } link)
                        {
                            links.Add(link);
                        }

                        continue;
                    }

                    candidates.Add(folder.FullName);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                notChecked.Add($"The folders on {windowsDrive} could not be listed.");
            }
        }

        var open = new List<OpenFolder>();
        foreach (var path in candidates.Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxFolders))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var rules = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access).GetAccessRules(true, true, typeof(SecurityIdentifier));
                var writers = rules.OfType<FileSystemAccessRule>()
                    .Where(r => r.AccessControlType == AccessControlType.Allow && !r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) && ChangesFiles(r.FileSystemRights))
                    .Select(r => r.IdentityReference)
                    .ToList();
                var who = EveryAccount.Where(e => writers.Any(w => e.Sid.Equals(w))).Select(e => e.Name).ToList();
                if (who.Count > 0)
                {
                    open.Add(new OpenFolder(path, who));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PrivilegeNotHeldException or InvalidOperationException)
            {
                notChecked.Add($"Who can change files in {path} could not be read.");
            }
        }

        return open;
    }

    private FolderLink? LinkOf(DirectoryInfo folder)
    {
        try
        {
            if (folder.LinkTarget is not { Length: > 0 } target || !Path.IsPathFullyQualified(target))
            {
                return null;
            }

            var shown = Core.Findings.DisplayText.Sanitize(target.StartsWith(@"\??\", StringComparison.Ordinal) ? target[4..] : target, 260);
            var root = Path.GetPathRoot(shown);
            var checkedThere = root is not null && environment.FixedDrives.Contains(root, StringComparer.OrdinalIgnoreCase);
            return new FolderLink(folder.FullName, shown, checkedThere);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
