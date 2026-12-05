using System.IO.Compression;
using System.Xml.Linq;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// M7a packaging dry run: the MSIX manifest declares no network capability. The template is checked on
/// every run; when AIGUARD_MSIX points at a built package (the CI packaging step sets it), the manifest
/// inside that package is checked too, so what ships is what was reviewed.
/// </summary>
public sealed class PackageManifestTests
{
    private static readonly string[] NetworkCapabilities =
    [
        "internetClient", "internetClientServer", "privateNetworkClientServer", "enterpriseAuthentication", "sharedUserCertificates", "lowLevelDevices",
    ];

    [Fact]
    public void TheManifestTemplateDeclaresNoNetworkCapability()
    {
        Check(File.ReadAllText(Repo.At("build", "msix", "AppxManifest.xml")), template: true);
    }

    [Fact]
    public void TheBuiltPackageManifestDeclaresNoNetworkCapability()
    {
        var package = Environment.GetEnvironmentVariable("AIGUARD_MSIX");
        if (string.IsNullOrEmpty(package))
        {
            return; // Only the CI packaging step builds a package; the template test above always runs.
        }

        File.Exists(package).ShouldBeTrue($"AIGUARD_MSIX is set but {package} does not exist");
        using var zip = ZipFile.OpenRead(package);
        var entry = zip.GetEntry("AppxManifest.xml").ShouldNotBeNull();
        using var reader = new StreamReader(entry.Open());
        Check(reader.ReadToEnd(), template: false);
    }

    private static void Check(string xml, bool template)
    {
        if (template)
        {
            xml = xml.Replace("$VERSION$", "0.1.0.0", StringComparison.Ordinal).Replace("$DISPLAYNAME$", Product.DisplayName, StringComparison.Ordinal);
        }

        var manifest = XDocument.Parse(xml);
        var capabilities = manifest.Descendants().Where(e => e.Name.LocalName is "Capability" or "DeviceCapability").ToList();
        var names = capabilities.Select(c => (string?)c.Attribute("Name") ?? string.Empty).ToList();

        names.ShouldNotContain(n => NetworkCapabilities.Contains(n, StringComparer.OrdinalIgnoreCase), "the package declares no network access");
        names.ShouldBe(["runFullTrust"], "a desktop (Win32) app needs runFullTrust and nothing else");
        // F10 (Advisor-approved 2026-10-20): Watch mode's "Start with Windows" task, declared off. F27b: the App Execution
        // Alias for Live mode watch's hook helper. Exactly these two: no protocol handlers, services or other aliases.
        var extensions = manifest.Descendants().Where(e => e.Name.LocalName == "Extension").ToList();
        extensions.Select(e => (string?)e.Attribute("Category")).ShouldBe(["windows.startupTask", "windows.appExecutionAlias"], ignoreOrder: true);
        var alias = extensions.Single(e => (string?)e.Attribute("Category") == "windows.appExecutionAlias");
        ((string?)alias.Attribute("Executable")).ShouldBe("aiguard-hook.exe");
        alias.Descendants().Where(e => e.Name.LocalName == "ExecutionAlias").Select(e => (string?)e.Attribute("Alias")).ShouldBe(["aiguard-hook.exe"], "the one name the hook command uses");
        var extension = extensions.Single(e => (string?)e.Attribute("Category") == "windows.startupTask");
        var task = extension.Elements().ShouldHaveSingleItem();
        task.Name.LocalName.ShouldBe("StartupTask");
        ((string?)task.Attribute("TaskId")).ShouldBe("AIGuardWatch");
        ((string?)task.Attribute("Enabled")).ShouldBe("false", "only the user turns it on");

        // F16: Windows checks every file of the package before each launch and offers Repair if one was changed.
        var integrity = manifest.Descendants().Single(e => e.Name.LocalName == "PackageIntegrity");
        ((string?)integrity.Elements().Single(e => e.Name.LocalName == "Content").Attribute("Enforcement")).ShouldBe("on");

        var identity = manifest.Descendants().Single(e => e.Name.LocalName == "Identity");
        ((string?)identity.Attribute("Publisher")).ShouldNotBeNull().ShouldContain("OID.2.25.311729368913984317654407730594956997722=1", customMessage: "the dry-run package is marked unsigned");
        manifest.Descendants().Single(e => e.Name.LocalName == "DisplayName" && e.Parent!.Name.LocalName == "Properties").Value.ShouldBe(Product.DisplayName);
    }
}
