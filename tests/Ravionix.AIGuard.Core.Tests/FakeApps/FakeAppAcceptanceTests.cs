using System.Text;
using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.AddOns;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Native;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.FakeApps;

/// <summary>
/// M5 acceptance (research report milestone table, Advisor brief 2026-10-09): an unsigned program
/// called Claude, a Claude shortcut that runs PowerShell with an encoded command, lookalike names, and
/// a Store app from the wrong publisher are High; a correctly signed vendor program and a genuine
/// browser web app are not flagged; "couldn't verify offline" is never High; nothing under %WINDIR% is
/// called a fake. Real signatures come from copies of dotnet.exe (see SignedBinaries); nothing runs.
/// </summary>
public sealed class FakeAppAcceptanceTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string Desktop => _tree.Environment.Desktop;

    private string StartMenu => Path.Combine(_tree.Environment.AppData, "Microsoft", "Windows", "Start Menu", "Programs");

    [Fact]
    public void AnUnsignedClaudeExeBehindADesktopShortcutIsHigh()
    {
        var fake = SignedBinaries.CopyUnsigned(Path.Combine(_tree.Home, "Downloads", "Claude", "Claude.exe"));
        var shortcut = Shortcut(Path.Combine(Desktop, "Claude.lnk"), fake);

        var finding = Fakes().Single(f => f.RuleId == "FAKE-UNSIGNED");

        finding.Severity.ShouldBe(Severity.High);
        finding.Agent.ShouldBe(AgentKind.ClaudeDesktop);
        finding.Location.Path.ShouldBe(fake, StringCompareShould.IgnoreCase);
        finding.RelatedLocations.ShouldContain(l => l.Path == shortcut);
        finding.Why.ShouldContain("outside Claude's usual install folders");
        finding.Fix.ShouldContain("https://claude.ai/download");
    }

    [Fact]
    public void AClaudeShortcutThatRunsPowerShellWithAnEncodedCommandIsHigh()
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("Write-Output 'ravionix test fixture'"));
        var shortcut = Path.Combine(StartMenu, "Claude.lnk");
        _tree.WriteBytes(shortcut, ShellLinkBuilder.Build(
            Path.Combine(_tree.Environment.WindowsDirectory, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            "-w hidden -enc " + encoded,
            environmentTarget: @"%windir%\System32\WindowsPowerShell\v1.0\powershell.exe"));

        var finding = Fakes().Single(f => f.RuleId == "FAKE-SHORTCUT-SCRIPT");

        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Path.ShouldBe(shortcut);
        finding.Evidence!.ShouldContain("powershell.exe -w hidden -enc");
        finding.Title.ShouldContain("runs a script or Windows tool");
    }

    [Theory]
    [InlineData("CIaude")]
    [InlineData("Сlaude")]
    [InlineData("C1aude Desktop")]
    [InlineData("ChatGРТ")]
    [InlineData("Copi1ot")]
    public void LookalikeNamesAreHighEvenWhenTheProgramIsSigned(string name)
    {
        var program = SignedBinaries.CopySigned(Path.Combine(_tree.Root, "apps", "x", "app.exe"));
        Shortcut(Path.Combine(Desktop, name + ".lnk"), program);

        var finding = Fakes().Single(f => f.RuleId == "FAKE-LOOKALIKE-NAME");

        finding.Severity.ShouldBe(Severity.High);
        finding.Evidence!.ShouldContain("lookalike letters");
    }

    [Fact]
    public void AnInstalledAppWithALookalikeDisplayNameIsHigh()
    {
        _tree.Registry.SetString(PolicyHive.CurrentUser, FakeAppScanner.UninstallKey + @"\ClaudeHelper", "DisplayName", "CIaude Desktop");

        var finding = Fakes().Single(f => f.RuleId == "FAKE-LOOKALIKE-NAME");

        finding.Location.Path.ShouldBe(@"HKCU\" + FakeAppScanner.UninstallKey + @"\ClaudeHelper");
        finding.Location.Key.ShouldBe("DisplayName");
    }

    [Fact]
    public void AValidSignatureFromTheWrongPublisherIsHigh()
    {
        // dotnet.exe is genuinely signed, by Microsoft; Claude's verified publisher is Anthropic, PBC.
        var program = SignedBinaries.CopySigned(Path.Combine(_tree.Environment.LocalAppData, "AnthropicClaude", "claude.exe"));

        var finding = Fakes().Single(f => f.RuleId == "FAKE-WRONG-SIGNER");

        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Path.ShouldBe(program, StringCompareShould.IgnoreCase);
        finding.Evidence.ShouldBe("signed by Microsoft Corporation");
    }

    [Fact]
    public void ATamperedProgramIsHigh()
    {
        var program = SignedBinaries.CopyTampered(Path.Combine(_tree.Environment.LocalAppData, "Programs", "cursor", "Cursor.exe"));

        var finding = Fakes().Single(f => f.RuleId == "FAKE-BAD-SIGNATURE");

        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Path.ShouldBe(program, StringCompareShould.IgnoreCase);
        finding.Agent.ShouldBe(AgentKind.Cursor);
    }

    /// <summary>
    /// The genuine-vendor case. dotnet.exe's signer is read at run time and used as the publisher of a
    /// test vendor, so the test does not depend on which Microsoft subject a given .NET build carries.
    /// </summary>
    [Fact]
    public void AProgramSignedByTheExpectedPublisherProducesNoFinding()
    {
        var folder = Path.Combine(_tree.Environment.LocalAppData, "Programs", "Contoso Assistant");
        var program = SignedBinaries.CopySigned(Path.Combine(folder, "Contoso.exe"));
        var signer = new WinTrustSignatureVerifier().Verify(program);
        signer.Status.ShouldBe(SignatureStatus.Valid);
        Shortcut(Path.Combine(Desktop, "Contoso Assistant.lnk"), program);
        Shortcut(Path.Combine(StartMenu, "Contoso Assistant.lnk"), program);

        var result = Scanner(TestPack(signer, @"%LOCALAPPDATA%\Programs\Contoso Assistant")).Scan();

        result.Findings.ShouldBeEmpty();
        result.Stats.Shortcuts.ShouldBe(2);
        result.Stats.Programs.ShouldBe(1, "two shortcuts and the install folder lead to one program");
    }

    [Fact]
    public void AWebAppShortcutOpenedByAGenuineBrowserIsNotFlagged()
    {
        var browser = SignedBinaries.CopySigned(Path.Combine(_tree.Environment.ProgramFiles, "Browser", "host.exe"));
        var signer = new WinTrustSignatureVerifier().Verify(browser);
        _tree.WriteBytes(Path.Combine(StartMenu, "Browser Apps", "Contoso Assistant.lnk"), ShellLinkBuilder.Build(browser, "--profile-directory=Default --app-id=abcdefghijklmnop"));

        var result = Scanner(TestPack(signer, @"%LOCALAPPDATA%\Programs\Contoso Assistant", vendorSigner: false, browserExe: "host.exe")).Scan();

        result.Findings.ShouldBeEmpty();
        result.Stats.Shortcuts.ShouldBe(1);
    }

    [Theory]
    [InlineData(SignatureStatus.NotVerifiableOffline, false, Severity.Medium)]
    [InlineData(SignatureStatus.NotVerifiableOffline, true, Severity.Info)]
    [InlineData(SignatureStatus.NotChecked, false, Severity.Info)]
    public void CouldNotVerifyOfflineIsNeverHigh(SignatureStatus status, bool inInstallFolder, Severity expected)
    {
        var folder = inInstallFolder ? Path.Combine(_tree.Environment.LocalAppData, "AnthropicClaude") : Path.Combine(_tree.Home, "Downloads");
        var program = _tree.WriteBytes(Path.Combine(folder, "claude.exe"), [(byte)'M', (byte)'Z']);
        Shortcut(Path.Combine(Desktop, "Claude.lnk"), program);

        // A self-signed certificate claiming "Anthropic, PBC" fails chain building: it never yields a subject, so it can never pass.
        _tree.Signatures = new FakeVerifier(new SignatureCheck(status, "self-signed", HResult: TrustResults.CertEUntrustedRoot));

        var findings = Fakes().Where(f => f.Location.Path.Equals(program, StringComparison.OrdinalIgnoreCase)).ToList();

        findings.Count.ShouldBe(1);
        findings[0].Severity.ShouldBe(expected);
        findings.ShouldNotContain(f => f.Severity == Severity.High);
    }

    [Fact]
    public void NothingUnderTheWindowsFolderIsCalledAFakeApp()
    {
        var windowsProgram = _tree.WriteBytes(Path.Combine(_tree.Environment.WindowsDirectory, "SystemApps", "Claude", "claude.exe"), [(byte)'M', (byte)'Z']);
        _tree.Registry.SetString(PolicyHive.LocalMachine, FakeAppScanner.UninstallKey + @"\Claude", "DisplayName", "Claude");
        _tree.Registry.SetString(PolicyHive.LocalMachine, FakeAppScanner.UninstallKey + @"\Claude", "DisplayIcon", windowsProgram + ",0");
        var verifier = new FakeVerifier(new SignatureCheck(SignatureStatus.NoSignature, "no digital signature"));
        _tree.Signatures = verifier;

        Fakes().ShouldBeEmpty();
        verifier.Calls.ShouldBe(0);
    }

    [Fact]
    public void AShortcutNamedForAnAiAppThatOpensAPlainWindowsProgramIsMediumNotHigh()
    {
        _tree.WriteBytes(Path.Combine(Desktop, "Copilot.lnk"), ShellLinkBuilder.Build(Path.Combine(_tree.Environment.WindowsDirectory, "notepad.exe")));

        var finding = Fakes().Single();

        finding.RuleId.ShouldBe("FAKE-SHORTCUT-SYSTEM-PROGRAM");
        finding.Severity.ShouldBe(Severity.Medium);
    }

    [Fact]
    public void AStoreAppUsingTheClaudeNameFromAnotherPublisherIsHighAndTheGenuineOneIsNot()
    {
        _tree.Registry.AddKey(PolicyHive.CurrentUser, FakeAppScanner.PackagesKey + @"\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc");
        _tree.Registry.AddKey(PolicyHive.CurrentUser, FakeAppScanner.PackagesKey + @"\Claude_1.0.0.0_x64__abcdefghjkmnp");
        _tree.Registry.AddKey(PolicyHive.CurrentUser, FakeAppScanner.PackagesKey + @"\Microsoft.WindowsNotepad_11.0.0.0_x64__8wekyb3d8bbwe");

        var result = _tree.ScanMachine();
        var finding = result.FakeAppFindings.Single(f => f.RuleId == "FAKE-STORE-PUBLISHER");

        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Path.ShouldEndWith("Claude_1.0.0.0_x64__abcdefghjkmnp");
        finding.Evidence!.ShouldContain("abcdefghjkmnp");
        result.FakeAppStats!.StorePackages.ShouldBe(2);

        // Advisor condition 5: the protected Store folder is reported as not inspected, not skipped silently.
        result.FakeAppFindings.ShouldContain(f => f.RuleId == "FAKE-STORE-FILES-NOT-INSPECTED" && f.Severity == Severity.Info);
    }

    [Fact]
    public void AShortcutThatOpensAStoreAppIsCheckedByItsPublisher()
    {
        var explorer = Path.Combine(_tree.Environment.WindowsDirectory, "explorer.exe");
        _tree.WriteBytes(Path.Combine(StartMenu, "Claude.lnk"), ShellLinkBuilder.Build(explorer, @"shell:AppsFolder\Claude_abcdefghjkmnp!Claude"));
        _tree.WriteBytes(Path.Combine(Desktop, "Claude.lnk"), ShellLinkBuilder.Build(explorer, @"shell:AppsFolder\Claude_pzs8sxrjxfjjc!Claude"));

        var finding = Fakes().Single();

        finding.RuleId.ShouldBe("FAKE-STORE-PUBLISHER");
        finding.Location.Path.ShouldEndWith(Path.Combine("Programs", "Claude.lnk"));
    }

    /// <summary>
    /// The vendor-folder check guesses at paths (WindowsApps\claude.exe). When the folder is closed, as
    /// WindowsApps is to non-admin users, a guess is not a finding; the Store-folder note covers it.
    /// </summary>
    [Fact]
    public void AGuessedProgramPathInAClosedFolderIsNotReported()
    {
        var store = Path.Combine(_tree.Environment.ProgramFiles, "WindowsApps");
        Directory.CreateDirectory(store);
        var info = new DirectoryInfo(store);
        var deny = new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User!,
            System.Security.AccessControl.FileSystemRights.ListDirectory | System.Security.AccessControl.FileSystemRights.ReadData,
            System.Security.AccessControl.AccessControlType.Deny);
        var acl = info.GetAccessControl();
        acl.AddAccessRule(deny);
        info.SetAccessControl(acl);

        try
        {
            Fakes().ShouldNotContain(f => f.RuleId == "FAKE-NOT-CHECKED");
        }
        finally
        {
            acl.RemoveAccessRule(deny);
            info.SetAccessControl(acl);
        }
    }

    [Fact]
    public void AnUnreadableShortcutWithAnAiNameIsMedium()
    {
        _tree.WriteBytes(Path.Combine(Desktop, "ChatGPT.lnk"), [1, 2, 3, 4]);

        var finding = Fakes().Single();

        finding.RuleId.ShouldBe("FAKE-SHORTCUT-UNREADABLE");
        finding.Severity.ShouldBe(Severity.Medium);
    }

    [Fact]
    public void AProgramInsideANeverReadFolderIsNeverOpened()
    {
        var hidden = _tree.WriteBytes(Path.Combine(_tree.ClaudeDir, "projects", "x", "Claude.exe"), [(byte)'M', (byte)'Z']);
        Shortcut(Path.Combine(Desktop, "Claude.lnk"), hidden);
        var verifier = new FakeVerifier(new SignatureCheck(SignatureStatus.NoSignature, "no digital signature"));
        _tree.Signatures = verifier;

        var finding = Fakes().Single();

        finding.RuleId.ShouldBe("FAKE-NOT-CHECKED");
        finding.Severity.ShouldBe(Severity.Info);
        verifier.Calls.ShouldBe(0);
    }

    [Fact]
    public void OrdinaryShortcutsAreIgnored()
    {
        var program = SignedBinaries.CopyUnsigned(Path.Combine(_tree.Root, "apps", "tool.exe"));
        foreach (var name in new[] { "Adobe Media Encoder 2025", "Mouse Cursor Settings", "Visual Studio 2022", "Notes", "Codex Gigas Viewer" })
        {
            Shortcut(Path.Combine(StartMenu, name + ".lnk"), program);
        }

        var result = _tree.ScanMachine();

        result.FakeAppFindings.ShouldBeEmpty();
        result.FakeAppStats!.Shortcuts.ShouldBe(0);
    }

    [Fact]
    public void TheReportCountsTheCheckAndListsWhatOfflineChecksCannotProve()
    {
        Shortcut(Path.Combine(Desktop, "Claude.lnk"), SignedBinaries.CopyUnsigned(Path.Combine(_tree.Home, "Downloads", "Claude.exe")));

        var result = _tree.ScanMachine();
        var text = AddOnAcceptanceTests.Text(result);
        var json = AddOnAcceptanceTests.Json(result);

        text.ShouldContain("AI app check: 1 shortcuts, 1 programs, 0 installed apps and 0 Store apps using an AI name; 0 not fully checked");
        text.ShouldContain("Unsigned program using the Claude name");
        text.ShouldContain("revoked");
        json.ShouldContain("\"fakeApps\"");
        json.ShouldContain("FAKE-UNSIGNED");
    }

    private string Shortcut(string path, string target) => _tree.WriteBytes(path, ShellLinkBuilder.Build(target));

    private IReadOnlyList<Finding> Fakes() => _tree.ScanMachine().FakeAppFindings;

    private FakeAppScanner Scanner(AiVendorPack pack) =>
        new(_tree.Environment, _tree.Reader(), _tree.Registry, _tree.Signatures, pack, new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()));

    /// <summary>A one-vendor pack whose publisher (or browser) is the signer just read from dotnet.exe.</summary>
    private static AiVendorPack TestPack(SignatureCheck signer, string installPath, bool vendorSigner = true, string browserExe = "unused.exe")
    {
        var publisher = $"{{ \"cn\": \"{signer.SubjectCommonName}\", \"o\": \"{signer.SubjectOrganization}\" }}";
        var json = $$"""
            {
              "id": "test", "version": "0.0.1", "source": "test",
              "vendors": [{
                "id": "contoso", "brand": "Contoso Assistant", "agent": null,
                "names": ["Contoso Assistant"], "keywords": [], "exeNames": ["Contoso.exe"],
                "publishers": [{{(vendorSigner ? publisher : string.Empty)}}], "msix": [],
                "installPaths": ["{{installPath.Replace("\\", "\\\\", StringComparison.Ordinal)}}"],
                "publisherSource": "test", "downloadPage": "https://contoso.example/download"
              }],
              "browsers": [{ "name": "Test browser", "exeNames": ["{{browserExe}}"], "publishers": [{{publisher}}], "publisherSource": "test" }]
            }
            """;
        return AiVendorPack.Load(new MemoryStream(Encoding.UTF8.GetBytes(json)));
    }

    private sealed class FakeVerifier(SignatureCheck result) : ISignatureVerifier
    {
        public int Calls { get; private set; }

        public SignatureCheck Verify(string path)
        {
            Calls++;
            return result;
        }
    }
}
