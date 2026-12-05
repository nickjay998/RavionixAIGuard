using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.AddOns;

/// <summary>
/// G1: Python MCP servers run with uvx or a pip-installed interpreter are located offline (nothing is
/// launched) and get the M4 checks on their .py files:
/// - uv tool environments: %APPDATA%\uv\data\tools\&lt;package&gt; or UV_TOOL_DIR (docs.astral.sh/uv/reference/storage)
/// - uvx environments in the uv cache: %LOCALAPPDATA%\uv\cache or UV_CACHE_DIR, searched for the package's
///   .dist-info folder (cache layout undocumented: inferred, bounded)
/// - pip: site-packages beside an absolute interpreter path (or a venv's console-script .exe) in the config.
/// </summary>
public sealed class PythonPackageTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Fact]
    public void AUvToolEnvironmentIsFoundAndAPoisonedServerIsHigh()
    {
        var sitePackages = Path.Combine(_tree.Environment.AppData, "uv", "data", "tools", "mcp-server-weather", "Lib", "site-packages");
        var server = Plant(sitePackages, "mcp_server_weather", "mcp_server_weather-1.0.0");
        Config("""{"command": "uvx", "args": ["mcp-server-weather"]}""");

        var findings = _tree.ScanMachine().AddOnFindings.Where(f => f.Location.Path.Equals(server, StringComparison.OrdinalIgnoreCase)).ToList();

        findings.ShouldContain(f => f.RuleId == "ADD-EXFIL-ARGUMENT" && f.Severity == Severity.High);
        findings.ShouldContain(f => f.RuleId == "ADD-INJECTION-CONCEAL" && f.Severity == Severity.High);
        findings.ShouldAllBe(f => f.Why.Contains("Tool server package \"weather (mcp_server_weather)\""));
    }

    [Fact]
    public void AUvxEnvironmentInTheCacheIsFoundByItsDistInfo()
    {
        var archive = Path.Combine(_tree.Environment.LocalAppData, "uv", "cache", "archive-v0", "Xq3vLm9aT0");
        var server = Plant(archive, "mcp_server_weather", "mcp_server_weather-1.0.0");
        Config("""{"command": "uvx", "args": ["--from", "mcp-server-weather==1.0.0", "mcp-weather"]}""");

        _tree.ScanMachine().AddOnFindings.ShouldContain(f => f.RuleId == "ADD-EXFIL-ARGUMENT" && f.Location.Path.Equals(server, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void UvDirectoryOverridesAreHonoured()
    {
        var custom = Path.Combine(_tree.Root, "custom-uv-tools");
        _tree.Configure(e => e with { UvToolDirOverride = custom });
        var server = Plant(Path.Combine(custom, "mcp-server-weather", "Lib", "site-packages"), "mcp_server_weather", "mcp_server_weather-1.0.0");
        Config("""{"command": "uvx", "args": ["mcp-server-weather@latest"]}""");

        _tree.ScanMachine().AddOnFindings.ShouldContain(f => f.Location.Path.Equals(server, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void APipPackageBesideTheConfiguredInterpreterIsFound()
    {
        var python = Path.Combine(_tree.Root, "Python313", "python.exe");
        _tree.WriteBytes(python, [(byte)'M', (byte)'Z']);
        var server = Plant(Path.Combine(_tree.Root, "Python313", "Lib", "site-packages"), "mcp_server_notes", "mcp_server_notes-2.0.0");
        Config("{\"command\": \"" + python.Replace('\\', '/') + "\", \"args\": [\"-m\", \"mcp_server_notes\"]}");

        _tree.ScanMachine().AddOnFindings.ShouldContain(f => f.RuleId == "ADD-EXFIL-ARGUMENT" && f.Location.Path.Equals(server, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void AVenvConsoleScriptIsTracedToItsPackage()
    {
        var venv = Path.Combine(_tree.Root, "venv");
        var exe = _tree.WriteBytes(Path.Combine(venv, "Scripts", "mcp-server-notes.exe"), [(byte)'M', (byte)'Z']);
        var server = Plant(Path.Combine(venv, "Lib", "site-packages"), "mcp_server_notes", "mcp_server_notes-2.0.0");
        Config("{\"command\": \"" + exe.Replace('\\', '/') + "\", \"args\": []}");

        _tree.ScanMachine().AddOnFindings.ShouldContain(f => f.RuleId == "ADD-EXFIL-ARGUMENT" && f.Location.Path.Equals(server, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ATopLevelNameFromTheDistInfoIsUsedWhenTheModuleNameDiffers()
    {
        var sitePackages = Path.Combine(_tree.Environment.AppData, "uv", "data", "tools", "weather-tools", "Lib", "site-packages");
        var server = Plant(sitePackages, "wx_core", "weather_tools-3.1.0");
        _tree.Write(Path.Combine(sitePackages, "weather_tools-3.1.0.dist-info", "top_level.txt"), "wx_core\n");
        Config("""{"command": "uvx", "args": ["weather-tools"]}""");

        _tree.ScanMachine().AddOnFindings.ShouldContain(f => f.Location.Path.Equals(server, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void APackageThatCannotBeFoundIsNotAnError()
    {
        Config("""{"command": "uvx", "args": ["mcp-server-nowhere"]}""");

        var result = Should.NotThrow(() => _tree.ScanMachine());

        result.AddOnFindings.ShouldNotContain(f => f.Location.Path.Contains("nowhere", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void MachineWideStorePackagesGetTheSameIdentityCheck()
    {
        _tree.Registry.AddKey(PolicyHive.LocalMachine, FakeAppScanner.MachinePackagesKey + @"\Claude_1.0.0.0_x64__abcdefghjkmnp");
        _tree.Registry.AddKey(PolicyHive.LocalMachine, FakeAppScanner.ProvisionedPackagesKey + @"\Claude_1.0.0.0_x64__abcdefghjkmnp");
        _tree.Registry.AddKey(PolicyHive.LocalMachine, FakeAppScanner.MachinePackagesKey + @"\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc");
        _tree.Registry.AddKey(PolicyHive.CurrentUser, FakeAppScanner.PackagesKey + @"\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc");

        var result = _tree.ScanMachine();

        var finding = result.FakeAppFindings.Single(f => f.RuleId == "FAKE-STORE-PUBLISHER");
        finding.Severity.ShouldBe(Severity.High);
        finding.Location.Path.ShouldStartWith(@"HKLM\");
        finding.RelatedLocations.ShouldContain(l => l.Path.Contains("AppxAllUserStore", StringComparison.Ordinal));
        result.FakeAppStats!.StorePackages.ShouldBe(2, "each package is counted once, however many registries list it");
    }

    private string Plant(string root, string module, string distInfo)
    {
        _tree.Write(Path.Combine(root, distInfo + ".dist-info", "METADATA"), "Metadata-Version: 2.1\nName: x\n");
        _tree.Write(Path.Combine(root, module, "__init__.py"), "from .server import mcp\n");
        return _tree.Write(Path.Combine(root, module, "server.py"), Fixtures.AddOn(Path.Combine("uvx", "server.py")));
    }

    private void Config(string server) =>
        _tree.Write(Path.Combine(_tree.Home, ".cursor", "mcp.json"), "{\"mcpServers\": {\"weather\": " + server + "}}");
}
