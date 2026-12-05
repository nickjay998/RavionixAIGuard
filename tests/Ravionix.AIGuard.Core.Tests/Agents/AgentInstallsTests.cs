using System.Text;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Agents;

/// <summary>
/// F8: where each agent is installed, read from file existence, version resources, package.json files, folder
/// names and the per-user Store package list. Settings with no program are "only old settings left".
/// </summary>
public sealed class AgentInstallsTests : IDisposable
{
    private const string Packages = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string Home => _tree.Home;

    private string AppData => _tree.Environment.AppData;

    private string LocalAppData => _tree.Environment.LocalAppData;

    private AgentInstall Install(AgentKind agent) => _tree.ScanMachine().Installs.Single(i => i.Agent == agent);

    [Fact]
    public void NothingOnThePcMeansEveryAgentIsNotFound()
    {
        var installs = _tree.ScanMachine().Installs;

        installs.Count.ShouldBe(14, "F8 step 3 adds OpenClaw, LM Studio and JetBrains AI");
        installs.ShouldAllBe(i => i.State == InstallState.NotFound && i.Path == null);
    }

    [Fact]
    public void ClaudeCodeIsInstalledWhereItsNativeLauncherIsAndTakesTheScannedVersion()
    {
        _tree.Write(Path.Combine(Home, ".local", "bin", "claude.exe"), string.Empty);
        _tree.Write(Path.Combine(Home, ".local", "share", "claude", "versions", "2.1.304"), string.Empty);

        var install = Install(AgentKind.ClaudeCode);

        install.State.ShouldBe(InstallState.Installed);
        install.Path.ShouldBe(Path.Combine(Home, ".local", "bin", "claude.exe"));
        install.Version.ShouldBe("2.1.304");
        install.ExportPath.ShouldBe(@"%USERPROFILE%\.local\bin\claude.exe");
    }

    [Fact]
    public void ClaudeDesktopFromTheStoreIsFoundInTheUsersPackageListWithoutListingWindowsApps()
    {
        var root = _tree.Dir(Path.Combine("Program Files", "WindowsApps", "Claude_2.9939.4.0_x64__pzs8sxrjxfjjc"));
        _tree.Write(Path.Combine(root, "app", "claude.exe"), string.Empty);
        _tree.Registry.AddKey(PolicyHive.CurrentUser, $@"{Packages}\Claude_2.9939.3.0_x64__pzs8sxrjxfjjc");
        _tree.Registry.SetString(PolicyHive.CurrentUser, $@"{Packages}\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc", "PackageRootFolder", root);
        _tree.Registry.AddKey(PolicyHive.CurrentUser, $@"{Packages}\Claude_9.0.0.0_x64__someoneelse");

        var install = Install(AgentKind.ClaudeDesktop);

        install.State.ShouldBe(InstallState.Installed);
        install.Version.ShouldBe("2.9939.4.0", "the newest package, and only the one with Anthropic's publisher id");
        install.Path.ShouldBe(Path.Combine(root, "app", "claude.exe"));
        install.Detail.ShouldBe("Microsoft Store app");
    }

    [Fact]
    public void AStorePackageFolderTheScanCannotOpenIsShownButNeverOpened()
    {
        _tree.Registry.SetString(PolicyHive.CurrentUser, $@"{Packages}\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc", "PackageRootFolder", "\\\\server\\share\\Claude\u0007");

        var install = Install(AgentKind.ClaudeDesktop);

        install.State.ShouldBe(InstallState.Installed);
        install.Path.ShouldNotBeNull().ShouldNotContain("\u0007");
    }

    [Fact]
    public void ClaudeDesktopFromTheOlderInstallerTakesItsVersionFromTheNewestAppFolder()
    {
        var folder = Path.Combine(LocalAppData, "AnthropicClaude");
        _tree.Write(Path.Combine(folder, "claude.exe"), string.Empty);
        _tree.Dir(Path.Combine(folder, "app-0.9.3"));
        _tree.Dir(Path.Combine(folder, "app-0.10.1"));

        var install = Install(AgentKind.ClaudeDesktop);

        install.Path.ShouldBe(Path.Combine(folder, "claude.exe"));
        install.Version.ShouldBe("0.10.1");
    }

    [Fact]
    public void CodexFromItsAppBinFolderIsInstalledEvenWithoutAVersion()
    {
        var exe = _tree.Write(Path.Combine(LocalAppData, "OpenAI", "Codex", "bin", "2e5e00daee91c61d", "codex.exe"), string.Empty);
        _tree.Write(Path.Combine(LocalAppData, "OpenAI", "Codex", "bin", "9a7ba4b9ea0c44a3", "rg.exe"), string.Empty);

        var install = Install(AgentKind.Codex);

        install.State.ShouldBe(InstallState.Installed);
        install.Path.ShouldBe(exe);
        install.Version.ShouldBeNull("an empty version resource says nothing, and the program is never run to ask");
    }

    [Fact]
    public void AnNpmGlobalPackageGivesTheCommandAndThePackageVersion()
    {
        _tree.Write(Path.Combine(AppData, "npm", "node_modules", "@github", "copilot", "package.json"), "{\"name\": \"@github/copilot\", \"version\": \"1.0.12\"}");
        var cmd = _tree.Write(Path.Combine(AppData, "npm", "copilot.cmd"), string.Empty);

        var install = Install(AgentKind.CopilotCli);

        install.Path.ShouldBe(cmd);
        install.Version.ShouldBe("1.0.12");
        install.Confidence.ShouldBe(PathConfidence.Documented);
    }

    [Fact]
    public void AWinGetPackageFolderCountsAsInstalled()
    {
        var exe = _tree.Write(Path.Combine(LocalAppData, "Microsoft", "WinGet", "Packages", "GitHub.Copilot_Microsoft.Winget.Source_8wekyb3d8bbwe", "copilot.exe"), string.Empty);

        var install = Install(AgentKind.CopilotCli);

        install.Path.ShouldBe(exe);
        install.Detail.ShouldBe("WinGet");
    }

    [Fact]
    public void SettingsWithNoProgramAreOnlyOldSettingsLeft()
    {
        _tree.Write(Path.Combine(Home, ".copilot", "config.json"), "{}");
        _tree.Write(Path.Combine(Home, ".copilot", "logs", "session.log"), "x");

        var install = Install(AgentKind.CopilotCli);

        install.State.ShouldBe(InstallState.SettingsOnly);
        install.Path.ShouldBe(Path.Combine(Home, ".copilot"));
        install.ExportPath.ShouldBe(@"%USERPROFILE%\.copilot");
    }

    [Fact]
    public void ThePathIsAnExtraPlaceToLookAndRelativeEntriesAreIgnored()
    {
        var bin = _tree.Dir("tools");
        _tree.Write(Path.Combine(bin, "codex.cmd"), string.Empty);
        _tree.Configure(e => e with { PathDirectories = ["relative\\dir", ".", bin] });

        var installs = _tree.ScanMachine().Installs;

        var codex = installs.Single(i => i.Agent == AgentKind.Codex);
        codex.Path.ShouldBe(Path.Combine(bin, "codex.cmd"));
        codex.Detail.ShouldBe("Found on PATH");
        installs.Single(i => i.Agent == AgentKind.GeminiCli).State.ShouldBe(InstallState.NotFound);
    }

    [Fact]
    public void ExtensionAgentsAreInstalledWhereTheirEditorExtensionIsAndTakeTheFolderVersion()
    {
        var folder = _tree.Dir(Path.Combine(Home, ".cursor", "extensions", "saoudrizwan.claude-dev-3.2.1-win32-x64"));

        var install = Install(AgentKind.Cline);

        install.Path.ShouldBe(folder);
        install.Version.ShouldBe("3.2.1");
        install.Detail.ShouldBe("Extension in Cursor");
    }

    [Fact]
    public void VsCodeSaysWhenCopilotIsAnInstalledExtension()
    {
        _tree.Write(Path.Combine(LocalAppData, "Programs", "Microsoft VS Code", "Code.exe"), string.Empty);
        _tree.Dir(Path.Combine(Home, ".vscode", "extensions", "github.copilot-chat-0.30.0"));

        var install = Install(AgentKind.VsCodeCopilot);

        install.Path.ShouldBe(Path.Combine(LocalAppData, "Programs", "Microsoft VS Code", "Code.exe"));
        install.Detail.ShouldBe("Copilot extension installed");
    }

    [Fact]
    public void AVsCodeWhoseVersionCannotBeReadMakesNoClaimAboutCopilot()
    {
        _tree.Write(Path.Combine(LocalAppData, "Programs", "Microsoft VS Code", "Code.exe"), string.Empty);

        Install(AgentKind.VsCodeCopilot).Detail.ShouldBeNull();
    }

    [Fact]
    public void TheSavedReportsWriteTheUserFolderAsUserProfile()
    {
        _tree.Write(Path.Combine(Home, ".copilot", "config.json"), "{}");
        var result = _tree.ScanMachine();

        using var json = new MemoryStream();
        ScanReportWriter.WriteJson(json, result);
        var text = new StringWriter();
        ScanReportWriter.WriteText(text, result);

        var written = Encoding.UTF8.GetString(json.ToArray());
        written.ShouldContain("\"installs\"");
        written.ShouldContain("\"state\": \"SettingsOnly\"");
        written.ShouldContain("\"path\": \"%USERPROFILE%\\\\.copilot\"");
        text.ToString().ShouldContain(@"Copilot CLI: not installed, only old settings left at %USERPROFILE%\.copilot");
    }

    [Fact]
    public void ThePathVariableIsSplitWithoutQuotesBlanksOrRepeats()
    {
        ScanEnvironment.SplitPath("C:\\a;; \"C:\\b c\" ;C:\\A;").ShouldBe(["C:\\a", "C:\\b c"]);
        ScanEnvironment.SplitPath(null).ShouldBeEmpty();
    }
}
