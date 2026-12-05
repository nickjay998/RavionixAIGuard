using System.Security.AccessControl;
using System.Security.Principal;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Agents;

/// <summary>
/// Agent sign-in files (Claude Code's .credentials.json, Codex's auth.json) are never opened. Their
/// existence is checked, and their permissions are read from the security descriptor, which does not
/// read file content (Advisor ruling, M0).
/// </summary>
public static class CredentialFiles
{
    /// <summary>Reads only the access list. Caller has already checked the file exists and is not a link.</summary>
    public static CredentialsState Check(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return CredentialsState.PermissionsUnknown;
        }

        try
        {
            var security = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
            var broad = new[]
            {
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            };

            var readable = rules.OfType<FileSystemAccessRule>().Any(rule =>
                rule.AccessControlType == AccessControlType.Allow
                && (rule.FileSystemRights & FileSystemRights.ReadData) != 0
                && broad.Contains(rule.IdentityReference as SecurityIdentifier));

            return readable ? CredentialsState.BroadlyReadable : CredentialsState.Present;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException or SystemException)
        {
            return CredentialsState.PermissionsUnknown;
        }
    }

    /// <summary>Adds evidence and, when the file is readable by other users, a High finding.</summary>
    public static void Report(AgentHelper helper, string path, string what, string holds)
    {
        ArgumentNullException.ThrowIfNull(helper);

        var probe = helper.Context.Reader.Probe(path, ignoreNeverRead: true);
        if (probe.Status != ReadStatus.Ok)
        {
            return;
        }

        helper.Evidence.Add(new AgentEvidence(what, probe.Path, PathConfidence.Documented));
        if (Check(probe.Path) == CredentialsState.BroadlyReadable)
        {
            helper.Add("CREDENTIALS-ACL", Severity.High, $"{helper.AgentName} sign-in file is readable by other users", new FindingLocation(probe.Path),
                holds + " Its permissions let Everyone, Users or Authenticated Users read it, so anyone else who signs in to this PC can use your account. The scanner checked the permissions only and did not open the file.",
                "Remove the broad entries in the file's Security properties, then sign out and back in to replace the token.",
                scope: ConfigScope.User);
        }
    }
}
