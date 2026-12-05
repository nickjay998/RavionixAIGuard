using NetArchTest.Rules;
using Ravionix.AIGuard.Fix;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// M6d (CLAUDE.md hard rule, owner change 9efbed9): only the Fix assembly may write to a file the scanner
/// inspects, and only the desktop app can reach it. Core, the CLI and the native assemblies stay read-only.
/// </summary>
public sealed class FixArchitectureTests
{
    [Fact]
    public void OnlyTheDesktopAppReferencesTheFixAssembly()
    {
        var referencing = Directory.EnumerateFiles(Repo.At("src"), "*.csproj", SearchOption.AllDirectories)
            .Where(p => File.ReadAllText(p).Contains("Ravionix.AIGuard.Fix.csproj", StringComparison.Ordinal))
            .Select(Path.GetFileNameWithoutExtension)
            .ToList();

        referencing.ShouldBe(["Ravionix.AIGuard.Desktop"]);
    }

    [Fact]
    public void CoreTheCliAndTheNativeAssembliesCannotReachTheFixCode()
    {
        foreach (var assembly in new[] { typeof(Product).Assembly, typeof(Cli.CliApp).Assembly, typeof(Native.ToolhelpProcessSnapshot).Assembly, typeof(Native.Shell.ShellLocation).Assembly })
        {
            var result = Types.InAssembly(assembly).ShouldNot().HaveDependencyOn("Ravionix.AIGuard.Fix").GetResult();
            result.IsSuccessful.ShouldBeTrue($"{assembly.GetName().Name}: {string.Join(", ", result.FailingTypeNames ?? [])}");
        }
    }

    [Fact]
    public void TheFixAssemblyHasNoNativeShellProcessOrNetworkAccess()
    {
        var result = Types.InAssembly(typeof(FixPlanner).Assembly)
            .ShouldNot()
            .HaveDependencyOnAny("Ravionix.AIGuard.Native", "System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.Net", "System.Runtime.InteropServices.DllImportAttribute")
            .GetResult();

        result.IsSuccessful.ShouldBeTrue(string.Join(", ", result.FailingTypeNames ?? []));
        File.Exists(Repo.At("src", "Ravionix.AIGuard.Fix", "NativeMethods.txt")).ShouldBeFalse("the fix code needs no Win32 functions");
    }

    [Fact]
    public void OnlyTheFixAssemblyWritesOutsideTheSaltAndTheExportedReport()
    {
        // The full list of writers is pinned by PrivacyFactsTests; here: every writer outside Fix is one of
        // the ones that never touch a scanned file (F10 adds Watch's own choices file, F11 AI Guard's integrity files, F15 the first-run agreement).
        var outside = Repo.SourceFiles("src")
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}Ravionix.AIGuard.Fix{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase))
            .Where(f => System.Text.RegularExpressions.Regex.IsMatch(File.ReadAllText(f), @"File\.(Write|Replace|Move)|FileMode\.(Create|CreateNew|Truncate)"))
            .Select(f => Path.GetFileName(f))
            .Order(StringComparer.Ordinal)
            .ToList();

        outside.ShouldBe(["AgreementStore.cs", "Integrity.cs", "SecretDetector.cs", "WatchSettingsStore.cs", "WindowsServices.cs"]);
    }
}
