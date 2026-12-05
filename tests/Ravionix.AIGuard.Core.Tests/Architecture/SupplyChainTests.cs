using System.Text.Json;
using System.Text.RegularExpressions;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// M7a supply chain: every project restores from a committed lock file, NuGet audits the whole graph,
/// and THIRD-PARTY-NOTICES.md lists exactly the packages the shipping projects resolve, with version and
/// licence. Adding, removing or bumping a package without updating the notices fails here.
/// </summary>
public sealed partial class SupplyChainTests
{
    [Fact]
    public void EveryProjectHasACommittedLockFile()
    {
        var projects = Directory.EnumerateFiles(Repo.Root, "*.csproj", SearchOption.AllDirectories)
            .Where(p => !p.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .ToList();

        projects.ShouldNotBeEmpty();
        projects.ShouldAllBe(p => File.Exists(Path.Combine(Path.GetDirectoryName(p)!, "packages.lock.json")));
    }

    [Fact]
    public void RestoreIsLockedAndAuditedEverywhere()
    {
        var props = File.ReadAllText(Repo.At("Directory.Build.props"));
        props.ShouldContain("<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>");
        props.ShouldContain("<NuGetAudit>true</NuGetAudit>");
        props.ShouldContain("<NuGetAuditMode>all</NuGetAuditMode>");
        props.ShouldContain("<NuGetAuditLevel>low</NuGetAuditLevel>");

        var ci = File.ReadAllText(Repo.At(".github", "workflows", "ci.yml"));
        ci.ShouldContain("dotnet restore --locked-mode");
    }

    [Fact]
    public void TheNoticesListExactlyTheShippingPackageGraph()
    {
        var resolved = Directory.EnumerateDirectories(Repo.At("src"))
            .Select(d => Path.Combine(d, "packages.lock.json"))
            .Where(File.Exists)
            .SelectMany(Packages)
            .Distinct()
            .Order()
            .ToList();

        var listed = PackageRow().Matches(File.ReadAllText(Repo.At("THIRD-PARTY-NOTICES.md")))
            .Select(m => (m.Groups["name"].Value, m.Groups["version"].Value, m.Groups["licence"].Value.Trim()))
            .ToList();

        listed.Select(l => $"{l.Item1} {l.Item2}").Order().ShouldBe(resolved);
        listed.ShouldAllBe(l => l.Item3.Length > 0);
    }

    private static IEnumerable<string> Packages(string lockFile)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(lockFile));
        foreach (var framework in document.RootElement.GetProperty("dependencies").EnumerateObject())
        {
            foreach (var package in framework.Value.EnumerateObject())
            {
                var type = package.Value.GetProperty("type").GetString();
                if (type is "Direct" or "Transitive" or "CentralTransitive")
                {
                    yield return $"{package.Name} {package.Value.GetProperty("resolved").GetString()}";
                }
            }
        }
    }

    /// <summary>A row of the package table: | `Name` | Version | Licence | ...</summary>
    [GeneratedRegex(@"^\|\s*`(?<name>[A-Za-z0-9.\-]+)`\s*\|\s*(?<version>[0-9A-Za-z.\-]+)\s*\|(?<licence>[^|]+)\|", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex PackageRow();
}
