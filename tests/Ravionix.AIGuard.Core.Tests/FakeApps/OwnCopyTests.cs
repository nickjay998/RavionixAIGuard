using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.AddOns;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.FakeApps;

/// <summary>
/// F23 (Advisor): AI Guard spots fake copies of itself. Anything using its name that isn't the running copy (or a package
/// we publish) is one High finding, "A copy of AI Guard from an unknown source", whose fix only removes the shortcut.
/// The genuine copy is never reported; a developer build gets an Info note.
/// </summary>
public sealed class OwnCopyTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string StartMenu => Path.Combine(_tree.Environment.AppData, "Microsoft", "Windows", "Start Menu", "Programs");

    private string Installed => Path.Combine(_tree.Root, "apps", "RavionixAIGuard");

    private string Shortcut(string name, string target) => _tree.WriteBytes(Path.Combine(StartMenu, name + ".lnk"), ShellLinkBuilder.Build(target));

    private IReadOnlyList<Finding> Scan(bool developerBuild = false) =>
        new FakeAppScanner(_tree.Environment, _tree.Reader(), _tree.Registry, _tree.Signatures, AiVendorPack.Embedded,
                new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()), new OwnCopy(Installed, null, developerBuild, []))
            .Scan().Findings;

    [Fact]
    public void TheGenuineRunningCopyIsNeverReported()
    {
        Shortcut("AI Guard", SignedBinaries.CopyUnsigned(Path.Combine(Installed, "Ravionix.AIGuard.Desktop.exe")));

        Scan().ShouldNotContain(f => f.RuleId.StartsWith("FAKE-", StringComparison.Ordinal) && f.Location.Path.StartsWith(Installed, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void OurDeveloperBuildGetsOnlyAnInfoNote()
    {
        Shortcut("AI Guard", SignedBinaries.CopyUnsigned(Path.Combine(Installed, "Ravionix.AIGuard.Desktop.exe")));

        var note = Scan(developerBuild: true).ShouldHaveSingleItem();
        note.RuleId.ShouldBe("FAKE-AIGUARD-DEV-BUILD");
        note.Severity.ShouldBe(Severity.Info);
    }

    [Theory]
    [InlineData("Ravionix AI Guard", "Downloads\\Ravionix AI Guard.exe")]   // an unsigned copy using our name
    [InlineData("Rav1onix AI Guard", "Downloads\\Rav1onix\\guard.exe")]     // a lookalike of our name
    [InlineData("Ravionix AI Guard", "Downloads\\setup-2026.exe")]          // a renamed program behind our name
    [InlineData("AI Guard", "Downloads\\Ravionix.AIGuard.Desktop.exe")]     // our exact exe name, outside a genuine place
    public void AnUnsignedCopyOrLookalikeIsHighAndItsFixOnlyRemovesTheShortcut(string name, string program)
    {
        var fake = SignedBinaries.CopyUnsigned(Path.Combine(_tree.Home, program));
        var shortcut = Shortcut(name, fake);

        // A lookalike name is reported on the shortcut and the unsigned program behind it on the program: both High.
        var copies = Scan().Where(f => f.RuleId == "FAKE-AIGUARD-COPY").ToList();
        copies.ShouldNotBeEmpty();
        copies.ShouldAllBe(f => f.Severity == Severity.High);
        var finding = copies[0];

        finding.Severity.ShouldBe(Severity.High);
        finding.Title.ShouldBe("A copy of AI Guard from an unknown source");
        new[] { finding.Location.Path }.Concat(finding.RelatedLocations.Select(l => l.Path)).ShouldContain(p => p == shortcut || p.Equals(fake, StringComparison.OrdinalIgnoreCase));
        finding.Fix.ShouldContain("Remove the shortcut to it (AI Guard never deletes a program for you)");
        finding.Why.ShouldContain("official GitHub releases");
    }

    [Fact]
    public void ACopySignedBySomeoneElseIsHigh()
    {
        // A real signature (dotnet.exe's), but not ours: until our signer is listed, only the running copy is trusted.
        var signed = SignedBinaries.CopySigned(Path.Combine(_tree.Home, "Downloads", "Ravionix AI Guard.exe"));
        Shortcut("Ravionix AI Guard", signed);

        var finding = Scan().Single(f => f.RuleId == "FAKE-AIGUARD-COPY");

        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Path.ShouldBe(signed, StringCompareShould.IgnoreCase);
    }

    /// <summary>
    /// F23 (Advisor): "AI Guard" alone is a generic name other products use. Without a Ravionix marker it is not ours to
    /// judge, so nothing is said, signed or not: never "a copy of AI Guard from an unknown source".
    /// </summary>
    [Theory]
    [InlineData("AI Guard", "Programs\\OtherVendor\\AI Guard.exe", true)]
    [InlineData("AI Guard", "Programs\\OtherVendor\\aiguard.exe", false)]
    [InlineData("aiguard", "Programs\\OtherVendor\\aiguard.exe", false)]
    [InlineData("A1 Guard", "Programs\\OtherVendor\\guard.exe", false)]
    [InlineData("Shield AI Guard Pro", "Programs\\OtherVendor\\shield.exe", true)]
    public void AnotherProductNamedAIGuardIsNotCalledOurs(string name, string program, bool hasSignature)
    {
        var path = Path.Combine(_tree.Root, program);
        var exe = hasSignature ? SignedBinaries.CopySigned(path) : SignedBinaries.CopyUnsigned(path);
        Shortcut(name, exe);

        var findings = Scan();

        findings.ShouldNotContain(f => f.RuleId.StartsWith("FAKE-AIGUARD", StringComparison.Ordinal));
        findings.ShouldNotContain(f => f.Title.Contains("AI Guard", StringComparison.Ordinal) && f.Severity >= Severity.Medium);
    }

    [Fact]
    public void TheFixUsesTheRemoveTheShortcutStepsNeverTheProgram()
    {
        var fake = SignedBinaries.CopyUnsigned(Path.Combine(_tree.Home, "Downloads", "Ravionix AI Guard.exe"));
        Shortcut("Ravionix AI Guard", fake);
        var finding = Scan().Single(f => f.RuleId == "FAKE-AIGUARD-COPY");
        var item = Ravionix.AIGuard.Core.Risk.RiskEngine.Build([finding], []).Items.Single();

        var steps = Ravionix.AIGuard.Core.Risk.GuidedFixes.For(item).Text;

        steps.ShouldContain("delete the shortcut");
        steps.ShouldNotContain("Uninstall it", Case.Sensitive);
    }
}
