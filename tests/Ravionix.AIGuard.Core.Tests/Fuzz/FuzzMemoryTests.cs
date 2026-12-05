using System.Text;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Fuzz;

/// <summary>Runs on its own, after the parallel tests, so the heap it measures is only its own work.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class FuzzMemoryRunsAlone
{
    public const string Name = "Fuzz memory, alone";
}

/// <summary>
/// F22b.1: memory stays flat over a long run. The rule packs' matcher caches grow with every new text (about 11 MB over
/// 1,200 random 2 KB inputs, without a release). The harness lets them go every so many inputs, and the heap after a full
/// collection then stays where it started.
/// </summary>
[Collection(FuzzMemoryRunsAlone.Name)]
public sealed class FuzzMemoryTests
{
    [Fact]
    public void MemoryStaysFlatWhenTheHarnessReleasesTheRuleCaches()
    {
        var random = new Random(5);
        var seed = Encoding.ASCII.GetBytes(new string([.. Enumerable.Range(0, 2000).Select(_ => (char)random.Next(0x21, 0x7F))]));
        Core.Memory.RuleCaches.Release();
        PropertyFuzzTests.TextProperties(seed);
        var start = GC.GetTotalMemory(forceFullCollection: true);

        for (var batch = 0; batch < 4; batch++)
        {
            var failures = FuzzHarness.Run("memory", seed, PropertyFuzzTests.TextProperties, FuzzLimits.Scanner, seedValue: 7 + batch, rounds: 150, truncations: false, releaseEvery: 150);

            failures.ShouldBeEmpty(FuzzHarness.Report(failures));
            var growth = GC.GetTotalMemory(forceFullCollection: true) - start;
            growth.ShouldBeLessThan(4L * 1024 * 1024, $"after {(batch + 1) * 150} inputs");
        }
    }
}
