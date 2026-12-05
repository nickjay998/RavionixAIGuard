using System.Text.RegularExpressions;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// F22a: the repository's own hardening stays as reviewed. Every action in every workflow is pinned to a full commit SHA
/// with its version beside it; CodeQL can only read code and write security results; the release workflow runs only by
/// hand, behind a switch and a protected environment, and only its one job can get an OIDC token or write attestations;
/// no workflow holds a secret value; Dependabot covers NuGet, the actions and the renderer's npm packages; and
/// SECURITY.md says where to report and how fast we answer.
/// </summary>
public sealed partial class RepoHardeningTests
{
    private static string Workflow(string name) => File.ReadAllText(Repo.At(".github", "workflows", name));

    [Fact]
    public void EveryActionIsPinnedToAFullCommitSha()
    {
        var workflows = Directory.GetFiles(Repo.At(".github", "workflows"), "*.yml");
        workflows.Length.ShouldBeGreaterThanOrEqualTo(3);
        foreach (var file in workflows)
        {
            foreach (Match use in Uses().Matches(File.ReadAllText(file)))
            {
                use.Groups["ref"].Value.ShouldMatch("^[0-9a-f]{40}$", $"{Path.GetFileName(file)}: {use.Value}");
                use.Groups["comment"].Value.ShouldMatch(@"^v\d+\.\d+\.\d+$", $"{Path.GetFileName(file)}: the version beside the pin");
            }
        }
    }

    [Fact]
    public void CodeQlCanOnlyReadCodeAndWriteResults()
    {
        var codeql = Workflow("codeql.yml");

        codeql.ShouldContain("permissions:\n  contents: read\n");
        Regex.Count(codeql, "security-events: write").ShouldBe(2, "only the two analysis jobs");
        codeql.ShouldNotContain("id-token");
        codeql.ShouldNotContain("contents: write");
        Regex.Count(codeql, "queries: security-extended").ShouldBe(2);
        codeql.ShouldContain("global-json-file: global.json");
        codeql.ShouldContain("schedule:");
    }

    [Fact]
    public void TheReleaseRunsOnlyByHandBehindASwitchAndAProtectedEnvironment()
    {
        var release = Workflow("release.yml");
        var on = release[release.IndexOf("\non:", StringComparison.Ordinal)..release.IndexOf("\npermissions:", StringComparison.Ordinal)];

        on.ShouldContain("workflow_dispatch:");
        on.ShouldNotContain("push:");
        on.ShouldNotContain("pull_request");
        on.ShouldNotContain("schedule");
        release.ShouldContain("\npermissions: {}\n", customMessage: "nothing by default");
        release.ShouldContain("if: vars.AIGUARD_RELEASE_ENABLED == 'true'");
        release.ShouldContain("environment: release");
        Regex.Count(release, "id-token: write").ShouldBe(1);
        Regex.Count(release, "attestations: write").ShouldBe(1);
        release.ShouldContain("actions/attest-build-provenance@");
        release.ShouldContain("./build/msix/sign.ps1");
        release.ShouldNotContain("client-secret");
    }

    /// <summary>The free preview release: by hand only, from main, tested first, attested, and unsigned (no signing step).</summary>
    [Fact]
    public void ThePreviewReleaseRunsOnlyByHandFromMainAndIsAttested()
    {
        var preview = Workflow("preview-release.yml");
        var on = preview[preview.IndexOf("\non:", StringComparison.Ordinal)..preview.IndexOf("\npermissions:", StringComparison.Ordinal)];

        on.ShouldContain("workflow_dispatch:");
        on.ShouldNotContain("push:");
        on.ShouldNotContain("pull_request");
        on.ShouldNotContain("schedule");
        preview.ShouldContain("\npermissions: {}\n", customMessage: "nothing by default");
        preview.ShouldContain("if: github.ref == 'refs/heads/main'");
        preview.ShouldContain("run: dotnet test --no-build -c Release");
        preview.ShouldContain("actions/attest-build-provenance@");
        preview.ShouldContain("--prerelease");
        preview.ShouldNotContain("sign.ps1");
        preview.ShouldNotContain("environment: release");
        File.ReadAllText(Repo.At("NOTICE")).ShouldContain("Copyright 2026 Nick J.");
    }

    [Fact]
    public void NoWorkflowHoldsASecretValue()
    {
        foreach (var file in Directory.GetFiles(Repo.At(".github", "workflows"), "*.yml"))
        {
            var text = File.ReadAllText(file);
            text.ShouldNotMatch(@"(?i)(password|client-secret|api[_-]?key)\s*:\s*[^$\s{]", Path.GetFileName(file));
            text.ShouldNotContain("secrets.", Case.Sensitive, $"{Path.GetFileName(file)}: ids come from variables; there are no secrets to use");
        }
    }

    [Fact]
    public void DependabotCoversNugetTheActionsAndTheRenderer()
    {
        var dependabot = File.ReadAllText(Repo.At(".github", "dependabot.yml"));

        foreach (var (ecosystem, directory) in new[] { ("nuget", "/"), ("github-actions", "/"), ("npm", "/tools/robot-render") })
        {
            dependabot.ShouldContain($"package-ecosystem: {ecosystem}\n    directory: \"{directory}\"");
        }

        Regex.Count(dependabot, "interval: weekly").ShouldBe(3);
        Regex.Count(dependabot, "open-pull-requests-limit: [1-3]\n").ShouldBe(3);
        Regex.Count(dependabot, "groups:").ShouldBe(3);
    }

    /// <summary>F22a.1 (Advisor): the SBOM tool comes from the repository's tool manifest at an exact version.</summary>
    [Fact]
    public void TheSbomToolComesFromThePinnedToolManifest()
    {
        var manifest = File.ReadAllText(Repo.At(".config", "dotnet-tools.json"));
        manifest.ShouldContain("\"cyclonedx\": {\n      \"version\": \"6.3.1\",");
        manifest.ShouldContain("\"rollForward\": false");

        var ci = Workflow("ci.yml");
        ci.ShouldContain("dotnet tool restore");
        ci.ShouldContain("dotnet tool run dotnet-CycloneDX ");
        foreach (var file in Directory.GetFiles(Repo.At(".github", "workflows"), "*.yml"))
        {
            File.ReadAllText(file).ShouldNotContain("tool install", Case.Insensitive, Path.GetFileName(file));
        }
    }

    /// <summary>
    /// F22a.1 (Advisor): the one job that can sign takes SignTool and the dlib from the hash-locked restore at exact paths.
    /// It installs nothing with winget and searches for no file, and sign.ps1 stops when a file is missing.
    /// </summary>
    [Fact]
    public void SigningUsesTheLockedPackagesAtExactPaths()
    {
        var release = Workflow("release.yml");
        foreach (var banned in new[] { "winget", "Get-ChildItem", "-Recurse", "-Filter", "*.dll", "-Dlib" })
        {
            release.ShouldNotContain(banned, Case.Insensitive);
        }

        var sign = File.ReadAllText(Repo.At("build", "msix", "sign.ps1"));
        foreach (var banned in new[] { "winget", "Get-ChildItem", "-Recurse", "Sort-Object" })
        {
            sign.ShouldNotContain(banned, Case.Insensitive);
        }

        sign.ShouldContain("--locked-mode");
        sign.ShouldContain(@"bin\$SignToolFolder\x64\signtool.exe""");
        sign.ShouldContain(@"bin\x64\Azure.CodeSigning.Dlib.dll""");
        sign.ShouldContain("throw \"Not found after the locked restore: $file\"");

        var versions = File.ReadAllText(Repo.At("Directory.Packages.props"));
        var lockFile = File.ReadAllText(Repo.At("build", "msix", "packages.lock.json"));
        foreach (var (package, variable) in new[] { ("Microsoft.Windows.SDK.BuildTools", "BuildToolsVersion"), ("Microsoft.ArtifactSigning.Client", "ArtifactSigningVersion") })
        {
            var version = Regex.Match(sign, $"\\${variable} = \"([^\"]+)\"", RegexOptions.None, TimeSpan.FromSeconds(1)).Groups[1].Value;
            version.ShouldNotBeEmpty(variable);
            versions.ShouldContain($"<PackageVersion Include=\"{package}\" Version=\"{version}\" />");
            lockFile.ShouldContain($"\"{package}\": {{");
            lockFile.ShouldContain($"\"resolved\": \"{version}\"");
        }

        File.ReadAllText(Repo.At("build", "msix", "Packaging.Tools.csproj"))
            .ShouldContain("<PackageReference Include=\"Microsoft.ArtifactSigning.Client\" ExcludeAssets=\"all\" />");
    }

    /// <summary>
    /// F23 (Advisor, owner-approved): the obfuscator is Obfuscar at an exact, hash-locked version, run by its exact path,
    /// on the protection assembly only (public names kept), right after the release publish. ExcludeAssets="all" keeps
    /// the package's build\obfuscar.props out of the tools project.
    /// </summary>
    [Fact]
    public void ObfuscationUsesTheLockedToolOnTheProtectionAssemblyOnly()
    {
        var script = File.ReadAllText(Repo.At("build", "obfuscate", "obfuscate.ps1"));
        foreach (var banned in new[] { "winget", "-Filter", "Invoke-WebRequest", "Start-BitsTransfer" })
        {
            script.ShouldNotContain(banned, Case.Insensitive);
        }

        Regex.IsMatch(script, @"Get-ChildItem[^\r\n]*-Recurse", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)).ShouldBeFalse("the tool is never found by a search");

        script.ShouldContain("--locked-mode");
        script.ShouldContain(@"""obfuscar\$ObfuscarVersion\tools\Obfuscar.Console.exe""");
        script.ShouldContain("throw \"Not found after the locked restore: $tool\"");
        Regex.Count(script, @"<Module file=", RegexOptions.None, TimeSpan.FromSeconds(1)).ShouldBe(1);
        script.ShouldContain("$dll = Join-Path $folderPath \"Ravionix.AIGuard.Protection.dll\"");
        script.ShouldContain("<Var name=\"KeepPublicApi\" value=\"true\" />");

        var version = Regex.Match(script, "\\$ObfuscarVersion = \"([^\"]+)\"", RegexOptions.None, TimeSpan.FromSeconds(1)).Groups[1].Value;
        version.ShouldBe("2.2.50");
        File.ReadAllText(Repo.At("Directory.Packages.props")).ShouldContain($"<PackageVersion Include=\"Obfuscar\" Version=\"{version}\" />");
        var lockFile = File.ReadAllText(Repo.At("build", "obfuscate", "packages.lock.json"));
        lockFile.ShouldContain("\"Obfuscar\": {");
        lockFile.ShouldContain($"\"resolved\": \"{version}\"");
        lockFile.ShouldContain("\"contentHash\":");

        var project = File.ReadAllText(Repo.At("build", "obfuscate", "Obfuscation.Tools.csproj"));
        project.ShouldContain("<PackageReference Include=\"Obfuscar\" ExcludeAssets=\"all\" />");
        var imports = Repo.At("build", "obfuscate", "obj", "Obfuscation.Tools.csproj.nuget.g.props");
        if (File.Exists(imports))
        {
            File.ReadAllText(imports).ShouldNotContain("obfuscar.props", Case.Insensitive);
        }

        var package = File.ReadAllText(Repo.At("build", "msix", "package.ps1"));
        package.IndexOf("build\\obfuscate\\obfuscate.ps1", StringComparison.Ordinal).ShouldBeGreaterThan(package.IndexOf("dotnet publish (", StringComparison.Ordinal), "obfuscated after the publish");
        package.IndexOf("build\\obfuscate\\obfuscate.ps1", StringComparison.Ordinal).ShouldBeLessThan(package.IndexOf("$makeAppx.FullName pack", StringComparison.Ordinal), "and before it is packed");

        // Nothing WPF reflects on and nothing serialised is in the obfuscated assembly.
        var protection = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Protection", "Ravionix.AIGuard.Protection.csproj"));
        protection.ShouldNotContain("UseWPF", Case.Insensitive);
        var result = NetArchTest.Rules.Types.InAssembly(typeof(Protection.SelfCheck).Assembly).ShouldNot()
            .HaveDependencyOnAny("System.Windows", "System.Xaml", "System.Text.Json", "System.Xml.Serialization", "System.Runtime.Serialization")
            .GetResult();
        result.IsSuccessful.ShouldBeTrue(string.Join(", ", result.FailingTypeNames ?? []));
    }

    [Fact]
    public void SecurityMdSaysWhereToReportAndHowFastWeAnswer()
    {
        var security = File.ReadAllText(Repo.At("SECURITY.md"));

        security.ShouldContain("security@ravionix.com");
        security.ShouldNotContain("angstroma.com");
        security.ShouldContain("**free, open-source project by Nick J.**");
        security.ShouldContain("https://ravionix.com/legal/responsible-disclosure");
        security.ShouldContain("within **3 business days**");
        security.ShouldContain("within **10 business days**");
        security.ShouldContain("## Safe harbour");
        security.ShouldContain("## Out of scope");
        security.ShouldContain("latest beta");
        File.ReadAllText(Repo.At("README.md")).ShouldContain("[SECURITY.md](SECURITY.md)");
    }

    /// <summary>
    /// F22a (owner): the contacts are ravionix.com's own (none invented), shown as plain text: nothing in the app can open
    /// a browser or a mail program, which would mean starting a process.
    /// </summary>
    [Fact]
    public void TheContactsArePlainTextAndNothingCanOpenThem()
    {
        global::Ravionix.AIGuard.Desktop.ViewModels.Contacts.Lines.ShouldBe([
            "Privacy policy: ravionix.com/legal/privacy · privacy@ravionix.com",
            "Terms: ravionix.com/legal/terms · legal@ravionix.com",
            "Help: hello@ravionix.com",
            "Security reports: security@ravionix.com",
            $"{Product.DisplayName} is a free, open-source project by Nick J.",
        ]);

        foreach (var file in Repo.SourceFiles("src"))
        {
            var text = File.ReadAllText(file);
            foreach (var launcher in new[] { "Process.Start", "ProcessStartInfo", "ShellExecute", "Launcher.Launch", "mailto:", "NavigateUri", "Hyperlink" })
            {
                text.ShouldNotContain(launcher, Case.Sensitive, $"{file}: {launcher}");
            }
        }

        File.ReadAllText(Repo.At("SECURITY.md")).ShouldContain("https://ravionix.com/legal/responsible-disclosure");
    }

    [GeneratedRegex(@"uses:\s*(?<action>[\w./-]+)@(?<ref>\S+)\s*#\s*(?<comment>\S+)", RegexOptions.None, 100)]
    private static partial Regex Uses();
}
