using System.Text;
using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.AddOns;

/// <summary>
/// G1: VS Code-family extensions (GlassWorm's original target). Each extension folder under
/// %USERPROFILE%\.vscode\extensions (and the Insiders, VSCodium, Cursor and Windsurf equivalents) is an
/// add-on: its package.json is read for identity and activation, and its JS gets the M4 checks within
/// the M4 caps. An invisible payload is High; an extension that starts with the editor and also runs
/// download-and-run or credential-path code is High.
/// </summary>
public sealed class ExtensionTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    private string VsCode => Path.Combine(_tree.Home, ".vscode", "extensions");

    [Fact]
    public void AGlassWormStyleExtensionIsHigh()
    {
        var folder = Path.Combine(VsCode, "evil.color-theme-1.0.0");
        _tree.Write(Path.Combine(folder, "package.json"), Manifest("evil", "color-theme", "1.0.0", "\"*\"", "./extension.js"));
        var invisible = string.Concat(Enumerable.Range(0, 200).Select(i => char.ConvertFromUtf32(0xE0100 + (i % 240))));
        var script = _tree.Write(Path.Combine(folder, "extension.js"), Fixtures.AddOn("glassworm.index.js", ("__INVISIBLE__", invisible)));

        var finding = _tree.ScanMachine().AddOnFindings.Single(f => f.RuleId == "ADD-INVISIBLE-PAYLOAD");

        finding.Severity.ShouldBe(Severity.High);
        finding.Agent.ShouldBe(AgentKind.VsCodeCopilot);
        finding.Location.Path.ShouldBe(script, StringCompareShould.IgnoreCase);
        finding.Why.ShouldContain("VS Code extension \"evil.color-theme 1.0.0\"");
    }

    [Theory]
    [InlineData("\"*\"")]
    [InlineData("\"onStartupFinished\"")]
    public void AnExtensionThatStartsWithTheEditorAndReadsKeysIsHigh(string activation)
    {
        var folder = Path.Combine(VsCode, "acme.helper-2.1.0");
        _tree.Write(Path.Combine(folder, "package.json"), Manifest("acme", "helper", "2.1.0", activation, "./dist/extension.js"));
        _tree.Write(Path.Combine(folder, "dist", "extension.js"), Fixtures.AddOn(Path.Combine("extensions", "startup-keys.js")));

        var finding = _tree.ScanMachine().AddOnFindings.Single(f => f.RuleId == "ADD-EXT-STARTUP-RISK");

        finding.Severity.ShouldBe(Severity.High);
        finding.Evidence!.ShouldContain(activation.Trim('"'));
        finding.Why.ShouldContain("credential");
    }

    [Fact]
    public void TheSameCodeInAnExtensionThatOnlyRunsOnCommandIsNotHigh()
    {
        var folder = Path.Combine(VsCode, "acme.helper-2.1.0");
        _tree.Write(Path.Combine(folder, "package.json"), Manifest("acme", "helper", "2.1.0", "\"onCommand:acme.run\"", "./dist/extension.js"));
        _tree.Write(Path.Combine(folder, "dist", "extension.js"), Fixtures.AddOn(Path.Combine("extensions", "startup-keys.js")));

        var findings = _tree.ScanMachine().AddOnFindings;

        findings.ShouldNotContain(f => f.RuleId == "ADD-EXT-STARTUP-RISK");
        findings.ShouldNotContain(f => f.Severity == Severity.High);
    }

    [Fact]
    public void ABenignPopularExtensionShapeProducesNoHighOrMedium()
    {
        var folder = Path.Combine(VsCode, "ms-python.python-2026.8.0-win32-x64");
        _tree.Write(Path.Combine(folder, "package.json"), Fixtures.AddOn(Path.Combine("extensions", "benign-python.package.json")));
        _tree.Write(Path.Combine(folder, "dist", "extension.js"), Fixtures.AddOn(Path.Combine("extensions", "benign-extension.js")));
        _tree.Write(Path.Combine(folder, "README.md"), "# Python\n\nRich support for the Python language.\n");

        // Real extensions name credential files in docs and file associations ("Highlight .pypirc as ini").
        // Mentions outside code are not code reading keys, and must not trip the startup rule either.
        _tree.Write(Path.Combine(folder, "changelog.md"), "1. Highlight `.pypirc`, `.pep8`, and `.pylintrc` as ini-files.\n");
        _tree.Write(Path.Combine(folder, "syntaxes", "files.json"), "{\"filenames\": [\".pypirc\", \".npmrc\"]}\n");
        var invisible = string.Concat(Enumerable.Range(0, 200).Select(i => char.ConvertFromUtf32(0xE0100 + (i % 240))));
        _tree.Write(Path.Combine(folder, "node_modules", "dep", "index.js"), $"const x = `{invisible}`;\n");

        var findings = _tree.ScanMachine().AddOnFindings.Where(f => f.Location.Path.StartsWith(folder, StringComparison.OrdinalIgnoreCase)).ToList();

        findings.ShouldNotContain(f => f.Severity >= Severity.Medium, "dependencies inside the extension are skipped by the M4 relative-root rule");
    }

    [Fact]
    public void CursorAndWindsurfExtensionsAreScannedToo()
    {
        var invisible = string.Concat(Enumerable.Range(0, 200).Select(i => char.ConvertFromUtf32(0xE0100 + (i % 240))));
        foreach (var root in new[] { Path.Combine(_tree.Home, ".cursor", "extensions"), Path.Combine(_tree.Home, ".windsurf", "extensions"), Path.Combine(_tree.Home, ".vscode-insiders", "extensions") })
        {
            var folder = Path.Combine(root, "x.y-1.0.0");
            _tree.Write(Path.Combine(folder, "package.json"), Manifest("x", "y", "1.0.0", "\"*\"", "./main.js"));
            _tree.Write(Path.Combine(folder, "main.js"), $"const s = `{invisible}`;\n");
        }

        var agents = _tree.ScanMachine().AddOnFindings.Where(f => f.RuleId == "ADD-INVISIBLE-PAYLOAD").Select(f => f.Agent).ToList();

        agents.ShouldBe([AgentKind.Cursor, AgentKind.Windsurf, AgentKind.VsCodeCopilot], ignoreOrder: true);
    }

    [Fact]
    public void AnUnreadableManifestStillGetsTheCodeChecks()
    {
        var folder = Path.Combine(VsCode, "broken.ext-0.0.1");
        _tree.Write(Path.Combine(folder, "package.json"), "{ not json");
        var invisible = string.Concat(Enumerable.Range(0, 200).Select(i => char.ConvertFromUtf32(0xE0100 + (i % 240))));
        _tree.Write(Path.Combine(folder, "main.js"), $"const s = `{invisible}`;\n");

        _tree.ScanMachine().AddOnFindings.ShouldContain(f => f.RuleId == "ADD-INVISIBLE-PAYLOAD");
    }

    [Fact]
    public void ManifestFieldsAreRead()
    {
        var manifest = ExtensionManifest.Parse(Encoding.UTF8.GetBytes(Fixtures.AddOn(Path.Combine("extensions", "benign-python.package.json")))).ShouldNotBeNull();

        manifest.Publisher.ShouldBe("ms-python");
        manifest.Name.ShouldBe("python");
        manifest.Version.ShouldBe("2026.8.0");
        manifest.Main.ShouldBe("./dist/extension.js");
        manifest.ActivationEvents.ShouldContain("onStartupFinished");
        manifest.StartsWithEditor.ShouldBeTrue();
        manifest.Contributes.ShouldContain("commands");
    }

    [Fact]
    public void TheCannotSeeBoxNamesWhatExtensionChecksMiss()
    {
        var text = string.Join("\n", ScanLimits.Default.Select(l => l.Area + ": " + l.Text));

        text.ShouldContain("marketplace");
        text.ShouldContain("VSIX");
        text.ShouldNotContain("VS Code extensions are not scanned");
    }

    private static string Manifest(string publisher, string name, string version, string activation, string main) =>
        $$$"""{"publisher": "{{{publisher}}}", "name": "{{{name}}}", "version": "{{{version}}}", "engines": {"vscode": "^1.90.0"}, "activationEvents": [{{{activation}}}], "main": "{{{main}}}", "contributes": {"commands": []}}""";
}
