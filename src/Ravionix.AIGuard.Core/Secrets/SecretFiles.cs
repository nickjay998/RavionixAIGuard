using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Secrets;

/// <summary>
/// Plain files every agent can read and that commonly hold keys: .env files (project roots and the
/// home folder, which Gemini CLI loads), PowerShell and Unix-style shell profiles, and package-manager
/// configs. They are read through <see cref="SafeFileReader"/>, so the never-read list, size caps and
/// link rules apply exactly as for agent configs.
/// </summary>
public static class SecretFiles
{
    private const int MaxEnvFilesPerProject = 25;

    public sealed record Result(IReadOnlyList<LocatedSecret> Secrets, IReadOnlyList<string> Checked);

    public static Result Scan(AgentScanContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var env = context.Environment;
        var reader = context.Reader;
        var secrets = new List<LocatedSecret>();
        var checkedFiles = new List<string>();

        void Read(string path, ConfigScope scope, string? project)
        {
            var read = reader.ReadAll(path, reader.Limits.MaxConfigBytes);
            if (!read.IsOk)
            {
                return;
            }

            checkedFiles.Add(read.Path);
            secrets.AddRange(SecretSweep.Text(context.Secrets, read.Content, read.Path, AgentKind.Workstation, scope, project));
        }

        foreach (var profile in new[]
        {
            Path.Combine(env.Documents, "PowerShell", "Microsoft.PowerShell_profile.ps1"),
            Path.Combine(env.Documents, "PowerShell", "profile.ps1"),
            Path.Combine(env.Documents, "PowerShell", "Microsoft.VSCode_profile.ps1"),
            Path.Combine(env.Documents, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
            Path.Combine(env.Documents, "WindowsPowerShell", "profile.ps1"),
            Path.Combine(env.UserProfile, ".bashrc"),
            Path.Combine(env.UserProfile, ".bash_profile"),
            Path.Combine(env.UserProfile, ".profile"),
            Path.Combine(env.UserProfile, ".zshrc"),
            Path.Combine(env.UserProfile, ".env"),
            Path.Combine(env.UserProfile, ".npmrc"),
            Path.Combine(env.UserProfile, ".pypirc"),
        })
        {
            Read(profile, ConfigScope.User, project: null);
        }

        var lister = new SafeDirectoryLister(reader);
        foreach (var project in context.Projects)
        {
            var envFiles = lister.Walk(project, maxDepth: 0).Entries
                .Where(e => !e.IsDirectory && (e.Name.Equals(".env", StringComparison.OrdinalIgnoreCase) || e.Name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) || e.Name.Equals(".npmrc", StringComparison.OrdinalIgnoreCase)))
                .Take(MaxEnvFilesPerProject);

            foreach (var file in envFiles)
            {
                Read(file.FullPath, ConfigScope.Project, project);
            }
        }

        return new Result(secrets, checkedFiles);
    }
}
