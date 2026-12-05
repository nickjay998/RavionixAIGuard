using System.Xml.Linq;
using Ravionix.AIGuard.Core.Tests.Architecture;
using Ravionix.AIGuard.Protection;
using Ravionix.AIGuard.Desktop.Protection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F16: AI Guard checks itself before anything else. An installed copy runs only when Windows says its files are
/// unchanged, it is signed by the Store or by us, and its family name (which carries the publisher) is ours. Any other
/// answer, including no answer, stops it. A developer build runs and says it isn't protected. The Protection page lists
/// every layer honestly, and the manifest turns on Windows' own check.
/// </summary>
public sealed class SelfCheckTests
{
    private const string Ours = "Ravionix.AIGuard_abcdefghijk12";

    private static readonly string[] Expected = [Ours];

    [Theory]
    [InlineData(PackageSignature.Store)]
    [InlineData(PackageSignature.Developer)]
    public async Task AnUnchangedCopyOfOursRuns(PackageSignature signature)
    {
        var result = await SelfCheck.RunAsync(new Facts { Signature = signature }, Expected);

        result.State.ShouldBe(SelfCheckState.Protected);
        result.Signature.ShouldBe(signature);
        result.MayRun.ShouldBeTrue();
    }

    [Fact]
    public async Task AChangedCopyDoesNotRun()
    {
        var result = await SelfCheck.RunAsync(new Facts { Intact = false }, Expected);

        result.State.ShouldBe(SelfCheckState.Changed);
        result.MayRun.ShouldBeFalse();
        result.Headline.ShouldBe("AI Guard has been changed or damaged");
        result.Why.ShouldContain("It won't scan, because results from a changed app can't be trusted.");
        SelfCheckResult.Repair.ShouldContain("Settings → Apps");
        SelfCheckResult.Repair.ShouldContain("Advanced options → Repair");
        SelfCheckResult.Repair.ShouldContain(Product.DisplayName);
    }

    [Fact]
    public async Task AChangedCopyIsReportedAsChangedEvenWhenItIsAlsoNotOurs()
    {
        var result = await SelfCheck.RunAsync(new Facts { Intact = false, Family = "Someone.Else_zzzzzzzzzzzzz" }, Expected);

        result.State.ShouldBe(SelfCheckState.Changed);
    }

    [Theory]
    [InlineData("Ravionix.AIGuard_zzzzzzzzzzzzz")]
    [InlineData("ravionix.aiguard_abcdefghijk12")]
    [InlineData("")]
    [InlineData(null)]
    public async Task ACopyFromAnotherPublisherDoesNotRun(string? family)
    {
        var result = await SelfCheck.RunAsync(new Facts { Family = family }, Expected);

        result.State.ShouldBe(SelfCheckState.NotOurs);
        result.MayRun.ShouldBeFalse();
    }

    /// <summary>F16 (Advisor): an unexpected kind is refused and named, so the first real signed install reports it.</summary>
    [Theory]
    [InlineData(PackageSignature.None)]
    [InlineData(PackageSignature.Enterprise)]
    [InlineData(PackageSignature.System)]
    public async Task AnUnsignedOrOtherwiseSignedCopyDoesNotRunAndSaysWhichKind(PackageSignature signature)
    {
        var result = await SelfCheck.RunAsync(new Facts { Signature = signature }, Expected);

        result.State.ShouldBe(SelfCheckState.NotOurs);
        result.UnexpectedSignature.ShouldBeTrue();
        result.MayRun.ShouldBeFalse();
        result.Why.ShouldContain($"\"{signature}\"");
    }

    /// <summary>F16 (Advisor): fails closed, and says it's a build problem, not a change on the user's PC.</summary>
    [Fact]
    public async Task WithNoFamilyNamesListedEveryInstalledCopyIsRefusedAsABuildProblem()
    {
        var result = await SelfCheck.RunAsync(new Facts(), []);

        result.State.ShouldBe(SelfCheckState.NotConfigured);
        result.MayRun.ShouldBeFalse();
        result.Headline.ShouldBe("This copy of AI Guard was built incorrectly");
        result.Why.ShouldStartWith("Nothing on your PC was changed.");
        result.Why.ShouldNotContain("changed or damaged");
        result.HowToFix.ShouldContain("Install the latest version");
    }

    [Fact]
    public async Task AChangedCopyIsStillReportedAsChangedWhenNoNamesAreListed()
    {
        var result = await SelfCheck.RunAsync(new Facts { Intact = false }, []);

        result.State.ShouldBe(SelfCheckState.Changed);
    }

    /// <summary>
    /// F16 (Advisor): a release build must list our family names. package.ps1 sets AIGUARD_RELEASE=1 and runs this test
    /// before packing a build with a real identity, so a release with an empty list can't be made.
    /// </summary>
    [Fact]
    public void AReleaseBuildListsOurFamilyNames()
    {
        if (System.Environment.GetEnvironmentVariable("AIGUARD_RELEASE") != "1")
        {
            return; // Only a release packaging run checks this; the empty list is expected until the owner has the names.
        }

        ExpectedPackage.FamilyNames.ShouldNotBeEmpty("fill ExpectedPackage.FamilyNames from Partner Center / the Artifact Signing subject (docs/signing.md)");
        ExpectedPackage.FamilyNames.ShouldAllBe(f => f.Contains('_'));
    }

    [Fact]
    public async Task WhenWindowsDoesNotAnswerItDoesNotRun()
    {
        var result = await SelfCheck.RunAsync(new Facts { Throws = new TimeoutException("no answer") }, Expected);

        result.State.ShouldBe(SelfCheckState.CouldNotCheck);
        result.MayRun.ShouldBeFalse();
    }

    [Fact]
    public async Task ADebugBuildWithNoPackageRunsAsADeveloperBuildAndSaysItIsNotProtected()
    {
        var facts = new Facts { HasIdentity = false };
        var result = await SelfCheck.RunAsync(facts, Expected, allowUnpackaged: true);

        result.State.ShouldBe(SelfCheckState.DeveloperBuild);
        result.MayRun.ShouldBeTrue();
        result.Headline.ShouldBe("Developer build: not protected");
        facts.Asked.ShouldBeFalse("there is no package to ask about");
    }

    /// <summary>F23: a Release build run outside a package (an extracted exe) says where to get it, and doesn't run.</summary>
    [Fact]
    public async Task AReleaseBuildWithNoPackageRefusesToRun()
    {
        var facts = new Facts { HasIdentity = false };
        var result = await SelfCheck.RunAsync(facts, Expected, allowUnpackaged: false);

        result.State.ShouldBe(SelfCheckState.Unpackaged);
        result.MayRun.ShouldBeFalse("nothing is read, watched or written");
        result.Why.ShouldStartWith("This copy of AI Guard wasn't installed from the Microsoft Store or ravionix.com, so it can't check that it's genuine.");
        result.HowToFix.ShouldBe("Please install it from the Microsoft Store or ravionix.com.");
        facts.Asked.ShouldBeFalse();
    }

    /// <summary>F23: a packaged, unchanged copy of ours runs whatever the build allows for unpackaged runs.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AGoodPackagedCopyRunsInEitherBuild(bool allowUnpackaged)
    {
        var result = await SelfCheck.RunAsync(new Facts(), Expected, allowUnpackaged);

        result.State.ShouldBe(SelfCheckState.Protected);
        result.MayRun.ShouldBeTrue();
    }

    /// <summary>
    /// F23: developer mode is compile-time. Only the Debug configuration defines DEV_UNPACKAGED, the constant matches the
    /// configuration these tests were built in, and the app never passes the setting (so it can't be flipped at run time).
    /// </summary>
    [Fact]
    public void OnlyADebugBuildMayRunOutsideAPackage()
    {
        var project = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Protection", "Ravionix.AIGuard.Protection.csproj"));
        project.ShouldContain("<DefineConstants Condition=\"'$(Configuration)' == 'Debug'\">$(DefineConstants);DEV_UNPACKAGED</DefineConstants>");
        System.Text.RegularExpressions.Regex.Count(File.ReadAllText(Repo.At("Directory.Build.props")) + project, "DEV_UNPACKAGED").ShouldBe(1);

#if DEBUG
        BuildFlavour.AllowsUnpackaged.ShouldBeTrue();
#else
        BuildFlavour.AllowsUnpackaged.ShouldBeFalse();
#endif

        var app = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "App.xaml.cs"));
        System.Text.RegularExpressions.Regex.IsMatch(app, @"SelfCheck\.RunAsync\([^;]*allowUnpackaged").ShouldBeFalse("the app takes the compiled default");
        app.ShouldContain("SelfCheck.RunAsync(");
    }

    [Fact]
    public void TheProtectionPageListsEveryLayerAndTheLimit()
    {
        var model = new MainViewModel(new NoScan(), new NoClipboard(), new NoSave(), new NoWriter(), new NoOpener(), TimeProvider.System).Protection;

        model.IsDeveloperBuild.ShouldBeTrue("not set by the app yet: the honest default is not protected");
        model.Layers.ShouldAllBe(l => l.Name == "Less safe changes" || l.Name == "AI Guard's records" || l.Name == "Watch being stopped" || !l.IsOn);

        model.SelfCheck = new SelfCheckResult(SelfCheckState.Protected, PackageSignature.Store);

        model.IsDeveloperBuild.ShouldBeFalse();
        model.Layers.Select(l => l.Name).ShouldBe(["App files", "Install folder", "Who published it", "AI Guard's records", "Watch being stopped", "Less safe changes", "Code it loads", "What it can't stop"]);
        model.Layers.Single(l => l.Name == "Who published it").Text.ShouldBe("Signed by the Microsoft Store.");
        var limit = model.Layers[^1];
        limit.IsOn.ShouldBeFalse();
        limit.Text.ShouldContain("can still close AI Guard");
        limit.Text.ShouldContain("Microsoft's antivirus programme");
    }

    [Fact]
    public void TheManifestTurnsOnWindowsPackageIntegrity()
    {
        var manifest = XDocument.Parse(File.ReadAllText(Repo.At("build", "msix", "AppxManifest.xml")));
        XNamespace uap10 = "http://schemas.microsoft.com/appx/manifest/uap/windows10/10";

        var integrity = manifest.Descendants(uap10 + "PackageIntegrity").ShouldHaveSingleItem();
        integrity.Parent!.Name.LocalName.ShouldBe("Properties");
        ((string?)integrity.Element(uap10 + "Content")!.Attribute("Enforcement")).ShouldBe("on");
        manifest.Descendants().Single(e => e.Name.LocalName == "TargetDeviceFamily").Attribute("MinVersion")!.Value.ShouldBe("10.0.19041.0", "PackageIntegrity needs 2004 or later");
    }

    [Fact]
    public void TheSelfCheckRunsBeforeTheTermsAndBeforeAnythingIsRead()
    {
        var app = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "App.xaml.cs"));
        var check = app.IndexOf("SelfCheck.RunAsync", StringComparison.Ordinal);

        check.ShouldBeGreaterThan(0);
        check.ShouldBeLessThan(app.IndexOf("new ThisPcScanService()", StringComparison.Ordinal));
        check.ShouldBeLessThan(app.IndexOf("AgreeFirst(", StringComparison.Ordinal));
        check.ShouldBeLessThan(app.IndexOf("new MainWindow()", StringComparison.Ordinal));
    }

    [Fact]
    public void NoSigningSecretIsInTheRepository()
    {
        var template = File.ReadAllText(Repo.At("build", "msix", "artifact-signing.metadata.template.json"));
        using var json = System.Text.Json.JsonDocument.Parse(template);
        foreach (var property in json.RootElement.EnumerateObject())
        {
            property.Value.GetString()!.ShouldStartWith("<", customMessage: $"{property.Name} stays a placeholder");
        }

        Directory.EnumerateFiles(Repo.Root, "metadata.json", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                && !f.Contains($"{Path.DirectorySeparatorChar}artifacts{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase))
            .ShouldBeEmpty();
    }

    private sealed class Facts : IPackageFacts
    {
        public bool HasIdentity { get; init; } = true;

        public bool Intact { get; init; } = true;

        public Exception? Throws { get; init; }

        public PackageSignature Signature { get; init; } = PackageSignature.Store;

        public string? Family { get; init; } = Ours;

        public bool Asked { get; private set; }

        public string? FamilyName => Family;

        public Task<bool> ContentIntactAsync()
        {
            Asked = true;
            return Throws is null ? Task.FromResult(Intact) : Task.FromException<bool>(Throws);
        }
    }

    private sealed class NoScan : IScanService
    {
        public Core.IO.ScanEnvironment Environment => throw new NotSupportedException();

        public Core.Agents.MachineScanResult Scan(CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class NoClipboard : IClipboardService
    {
        public void SetText(string text)
        {
        }
    }

    private sealed class NoSave : ISaveFileService
    {
        public string? AskForHtmlPath(string suggestedFileName) => null;
    }

    private sealed class NoWriter : IReportFileWriter
    {
        public void Write(string path, string text)
        {
        }
    }

    private sealed class NoOpener : IFileLocationOpener
    {
        public (bool Opened, string? Reason) TryOpen(string path) => (false, null);
    }
}
