using System.Text.RegularExpressions;
using NetArchTest.Rules;
using Ravionix.AIGuard.Core;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Processes;
using Ravionix.AIGuard.Native;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// The read-only process wrapper (design note section 11), held to its promise by tests rather than
/// by review alone: a fixed list of Win32 functions, one access right, and no managed Process API.
/// </summary>
public sealed class NativeSurfaceTests
{
    /// <summary>
    /// The complete native surface. Adding a line here is a design change for the Advisor to review:
    /// nothing that creates, terminates, injects into, debugs or writes to a process may be added.
    /// </summary>
    private static readonly string[] ApprovedFunctions =
    [
        "CreateToolhelp32Snapshot",
        "Process32FirstW",
        "Process32NextW",
        "OpenProcess",
        "QueryFullProcessImageNameW",
        "CloseHandle",

        // M5 offline Authenticode check (Advisor, 2026-10-09; design note section 16).
        "WinVerifyTrust",
        "WTHelperProvDataFromStateData",
        "WTHelperGetProvSignerFromChain",
        "WTHelperGetProvCertFromChain",

        // F10 Watch mode, how an agent was started (Advisor, 2026-10-20; design note section 32). The command line
        // through the undocumented ProcessCommandLineInformation class, on the limited-information handle only, and
        // only for a process in this user's own session.
        "NtQueryInformationProcess",
        "ProcessIdToSessionId",

        // F12, whether an agent runs as administrator (Advisor, 2026-10-21; design note section 34). A scoped
        // exception to the F10 "no other call on the handle" rule: only for a process the launch reader already
        // knows is an agent, OpenProcessToken with TOKEN_QUERY alone, GetTokenInformation with TokenElevation
        // alone, the token closed at once, one bool out. Exactly these two; nothing else on the token.
        "OpenProcessToken",
        "GetTokenInformation",

        // F22c startup hardening (Advisor, owner-approved 2026-10-28; design note section 46). This process only, set
        // once at start: where DLLs may come from, and three mitigation policies. GetProcessMitigationPolicy reads them
        // back for the culture test, on this process's own pseudo-handle.
        "SetDefaultDllDirectories",
        "SetDllDirectory",
        "SetProcessMitigationPolicy",
        "GetProcessMitigationPolicy",

        // F25c added SetThreadPriority for Windows' background mode; F25d took it out again: with other programs using
        // the disk, background-mode reads starved and a scan stalled for minutes (design note section 50).
    ];

    /// <summary>Types CsWin32 is asked to generate by name. Pinned separately from the functions.</summary>
    private static readonly string[] ApprovedTypes =
    [
        "WINTRUST_DATA",
        "WINTRUST_FILE_INFO",

        // F22c: the three policies set, and no others (not ACG, not Microsoft-signed-only).
        "PROCESS_MITIGATION_IMAGE_LOAD_POLICY",
        "PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY",
        "PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY",
    ];

    private static List<string> Listed() =>
        File.ReadAllLines(Repo.At("src", "Ravionix.AIGuard.Native", "NativeMethods.txt"))
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith("//", StringComparison.Ordinal))
            .ToList();

    /// <summary>Win32 type names are upper case with underscores; function names are not.</summary>
    private static bool IsTypeName(string name) => name.All(c => char.IsUpper(c) || char.IsDigit(c) || c == '_');

    [Fact]
    public void NativeMethodsFunctionsAreExactlyTheApprovedReadOnlySet()
    {
        Listed().Where(n => !IsTypeName(n)).ShouldBe(ApprovedFunctions, ignoreOrder: true);
    }

    [Fact]
    public void NativeMethodsTypesAreExactlyTheApprovedSet()
    {
        Listed().Where(IsTypeName).ShouldBe(ApprovedTypes, ignoreOrder: true);
    }

    [Fact]
    public void WinVerifyTrustIsOnlyEverCalledOfflineWithoutUi()
    {
        var sources = Repo.SourceFiles("src", "Ravionix.AIGuard.Native")
            .Select(File.ReadAllText)
            .Where(t => t.Contains("WinVerifyTrust(", StringComparison.Ordinal))
            .ToList();

        sources.Count.ShouldBe(1, "one file holds every WinVerifyTrust call");
        var text = sources[0];
        Assigned(text, "fdwRevocationChecks").ShouldBe(["WINTRUST_DATA_REVOCATION_CHECKS.WTD_REVOKE_NONE"]);
        Assigned(text, "dwProvFlags").ShouldBe(["WINTRUST_DATA_PROVIDER_FLAGS.WTD_REVOCATION_CHECK_NONE | WINTRUST_DATA_PROVIDER_FLAGS.WTD_CACHE_ONLY_URL_RETRIEVAL"]);
        Assigned(text, "dwUIChoice").ShouldBe(["WINTRUST_DATA_UICHOICE.WTD_UI_NONE"]);
        text.ShouldNotContain("dwProvFlags |=");

        // CLOSE runs in a finally block, so the state data is freed on every path.
        Regex.IsMatch(text, @"finally\s*\{\s*data\.dwStateAction\s*=\s*WINTRUST_DATA_STATE_ACTION\.WTD_STATEACTION_CLOSE;").ShouldBeTrue();
    }

    /// <summary>Every value assigned to a field in the source, so a second assignment cannot slip in.</summary>
    private static List<string> Assigned(string text, string field) =>
        Regex.Matches(text, field + @"\s*\|?=\s*(?<v>[^,;\r\n]+)").Select(m => m.Groups["v"].Value.Trim()).ToList();

    /// <summary>
    /// M6c "Open file location" (Advisor, 2026-10-09): shell functions in their own assembly, used
    /// only by the desktop app. CoInitializeEx/CoUninitialize were not needed (the WPF UI thread is
    /// STA and the CLR has already initialised COM on it), so they are not listed.
    /// </summary>
    private static readonly string[] ApprovedShellFunctions = ["ILCreateFromPathW", "SHOpenFolderAndSelectItems", "ILFree"];

    [Fact]
    public void ShellMethodsListIsExactlyTheApprovedSetWithNoTypes()
    {
        var listed = File.ReadAllLines(Repo.At("src", "Ravionix.AIGuard.Native.Shell", "NativeMethods.txt"))
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith("//", StringComparison.Ordinal))
            .ToList();

        listed.ShouldBe(ApprovedShellFunctions, ignoreOrder: true);
    }

    [Fact]
    public void EveryItemIdListIsFreedInAFinallyBlock()
    {
        var text = string.Join('\n', Repo.SourceFiles("src", "Ravionix.AIGuard.Native.Shell").Select(File.ReadAllText));

        Regex.Count(text, @"ILCreateFromPath\(").ShouldBe(1);
        Regex.IsMatch(text, @"finally\s*\{\s*PInvoke\.ILFree\(").ShouldBeTrue();
        text.ShouldNotContain("CoInitialize");
    }

    [Fact]
    public void OnlyTheDesktopAppCanReachTheShellFunctions()
    {
        foreach (var assembly in new[] { typeof(Product).Assembly, typeof(ToolhelpProcessSnapshot).Assembly, typeof(Cli.CliApp).Assembly })
        {
            var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOn("Ravionix.AIGuard.Native.Shell").GetResult();
            result.IsSuccessful.ShouldBeTrue($"{assembly.GetName().Name}: {string.Join(", ", result.FailingTypeNames ?? [])}");
        }

        var referencing = Directory.EnumerateFiles(Repo.At("src"), "*.csproj", SearchOption.AllDirectories)
            .Where(p => File.ReadAllText(p).Contains("Ravionix.AIGuard.Native.Shell.csproj", StringComparison.Ordinal))
            .Select(Path.GetFileNameWithoutExtension)
            .ToList();
        referencing.ShouldBe(["Ravionix.AIGuard.Desktop"]);
    }

    [Fact]
    public void TheShellAssemblyHasNoManagedProcessOrNetworkAccess()
    {
        var result = Types.InAssembly(typeof(Native.Shell.ShellLocation).Assembly)
            .ShouldNot()
            .HaveDependencyOnAny("System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.Net.Http", "System.Net.Sockets")
            .GetResult();

        result.IsSuccessful.ShouldBeTrue(string.Join(", ", result.FailingTypeNames ?? []));
    }

    [Fact]
    public void OpenProcessIsOnlyEverAskedForLimitedQueryRights()
    {
        var calls = Repo.SourceFiles("src", "Ravionix.AIGuard.Native")
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), @"OpenProcess\((?<args>[^;]*)\)").Select(m => m.Groups["args"].Value))
            .ToList();

        calls.ShouldNotBeEmpty();
        calls.ShouldAllBe(args => args.Contains("PROCESS_QUERY_LIMITED_INFORMATION") && !args.Contains('|'));
    }

    [Fact]
    public void TheTokenIsOnlyEverOpenedToAskWhetherItIsElevated()
    {
        var files = Repo.SourceFiles("src", "Ravionix.AIGuard.Native")
            .Select(File.ReadAllText)
            .Where(t => t.Contains("OpenProcessToken(", StringComparison.Ordinal) || t.Contains("GetTokenInformation(", StringComparison.Ordinal))
            .ToList();

        files.Count.ShouldBe(1, "one method holds the elevation query");
        var text = files[0];
        var opens = Regex.Matches(text, @"OpenProcessToken\((?<args>[^;]*)\)").Select(m => m.Groups["args"].Value).ToList();
        opens.Count.ShouldBe(1);
        opens[0].ShouldContain("TOKEN_ACCESS_MASK.TOKEN_QUERY,");
        opens[0].ShouldNotContain("|");
        var asks = Regex.Matches(text, @"GetTokenInformation\((?<args>[^;]*)\)").Select(m => m.Groups["args"].Value).ToList();
        asks.Count.ShouldBe(1);
        asks[0].ShouldContain("TOKEN_INFORMATION_CLASS.TokenElevation,");

        // The token is closed in a finally block, so it is let go on every path.
        Regex.IsMatch(text, @"finally\s*\{\s*PInvoke\.CloseHandle\(token\);").ShouldBeTrue();
    }

    /// <summary>
    /// F22c: the hardening is the first statement of the app's own Main, which is the project's StartupObject, and it
    /// only ever sets these three policies on this process. No ACG (dynamic code) and no signed-only images: .NET makes
    /// code at run time and the app loads its own DLLs.
    /// </summary>
    [Fact]
    public void StartupHardeningRunsFirstAndSetsOnlyTheApprovedPolicies()
    {
        var program = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Program.cs"));
        Regex.IsMatch(program, @"public static void Main\(\)\s*\{\s*Hardening = StartupHardening\.Apply\(\);").ShouldBeTrue("Apply is the first statement of Main");
        File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Desktop", "Ravionix.AIGuard.Desktop.csproj"))
            .ShouldContain("<StartupObject>Ravionix.AIGuard.Desktop.Program</StartupObject>");

        var text = File.ReadAllText(Repo.At("src", "Ravionix.AIGuard.Native", "StartupHardening.cs"));
        Regex.Matches(text, @"PROCESS_MITIGATION_POLICY\.(?<p>\w+)").Select(m => m.Groups["p"].Value).Distinct()
            .ShouldBe(["ProcessImageLoadPolicy", "ProcessStrictHandleCheckPolicy", "ProcessExtensionPointDisablePolicy"], ignoreOrder: true);
        Regex.Count(text, @"PInvoke\.SetProcessMitigationPolicy\(").ShouldBe(1, "one call, through Set<T>");
        Regex.Count(text, @"Set\(PROCESS_MITIGATION_POLICY\.").ShouldBe(3);
        Regex.Count(text, @"PInvoke\.GetProcessMitigationPolicy\(CurrentProcess,").ShouldBe(1, "read-back on this process only");
        text.ShouldContain("new(-1)");

        var sources = Repo.SourceFiles("src").Where(f => !f.EndsWith("StartupHardening.cs", StringComparison.Ordinal)).Select(File.ReadAllText).ToList();
        sources.ShouldNotContain(t => t.Contains("StartupHardening.Apply(", StringComparison.Ordinal) && !t.Contains("public static void Main()", StringComparison.Ordinal),
            "only Program.Main applies it");
    }

    [Fact]
    public void NativeAssemblyHasNoManagedProcessOrNetworkAccess()
    {
        var result = Types.InAssembly(typeof(ToolhelpProcessSnapshot).Assembly)
            .ShouldNot()
            .HaveDependencyOnAny("System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.Net.Http", "System.Net.Sockets")
            .GetResult();

        result.IsSuccessful.ShouldBeTrue(string.Join(", ", result.FailingTypeNames ?? []));
    }

    [Fact]
    public void ARealSnapshotSeesThisTestProcess()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var processes = new ToolhelpProcessSnapshot().Capture();

        processes.Count.ShouldBeGreaterThan(5);
        var self = processes.Single(p => p.ProcessId == Environment.ProcessId);
        self.ImagePath.ShouldNotBeNull();
        File.Exists(self.ImagePath).ShouldBeTrue();
    }

    [Theory]
    [InlineData("claude.exe", @"\.local\bin\claude.exe", Findings.AgentKind.ClaudeCode)]
    [InlineData("claude.exe", @"\AppData\Local\AnthropicClaude\app-1.2.3\claude.exe", Findings.AgentKind.ClaudeDesktop)]
    [InlineData("Cursor.exe", null, Findings.AgentKind.Cursor)]
    [InlineData("Code.exe", null, Findings.AgentKind.VsCodeCopilot)]
    [InlineData("codex.exe", null, Findings.AgentKind.Codex)]
    [InlineData("Windsurf.exe", null, Findings.AgentKind.Windsurf)]
    public void ProcessesAreMatchedToAgents(string image, string? pathUnderHome, Findings.AgentKind expected)
    {
        var environment = new ScanEnvironment
        {
            UserProfile = @"C:\Users\me",
            AppData = @"C:\Users\me\AppData\Roaming",
            LocalAppData = @"C:\Users\me\AppData\Local",
            ProgramFiles = @"C:\Program Files",
            ProgramData = @"C:\ProgramData",
        };

        var path = pathUnderHome is null ? null : @"C:\Users\me" + pathUnderHome;
        RunningAgents.Classify(new RunningProcess(1, 0, image, path), environment).ShouldBe(expected);
        RunningAgents.Classify(new RunningProcess(1, 0, "notepad.exe", null), environment).ShouldBeNull();
    }
}

/// <summary>The user-visible product name lives in one constant (Advisor request, M2).</summary>
public sealed class ProductNameTests
{
    [Fact]
    public void TheDisplayNameIsWrittenOutOnlyInProductCs()
    {
        var offenders = Repo.SourceFiles("src")
            .Where(f => !f.EndsWith("Product.cs", StringComparison.OrdinalIgnoreCase))
            .Where(f => Regex.IsMatch(File.ReadAllText(f), "\"[^\"\\n]*" + Regex.Escape(Product.DisplayName)))
            .ToList();

        offenders.ShouldBeEmpty();
    }
}

internal static class Repo
{
    public static string Root
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "RavionixAIGuard.slnx")))
            {
                dir = dir.Parent;
            }

            return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
        }
    }

    public static string At(params string[] parts) => Path.Combine([Root, .. parts]);

    public static IEnumerable<string> SourceFiles(params string[] parts) =>
        Directory.EnumerateFiles(At(parts), "*.*", SearchOption.AllDirectories)
            .Where(f => (f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".xaml", StringComparison.OrdinalIgnoreCase))
                && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase)
                && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase));
}
