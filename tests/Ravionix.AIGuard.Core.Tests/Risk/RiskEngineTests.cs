using Ravionix.AIGuard.Core.AddOns;
using Ravionix.AIGuard.Core.FakeApps;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Risk;
using Ravionix.AIGuard.Core.Tests.Support;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Risk;

/// <summary>
/// M6 risk engine: one list of plain-language items over every scanner's findings, merged so the same
/// thing is reported once with every place it was seen, and a machine rating from a stated rule
/// (Advisor, 2026-10-09): the worst level wins, Info never changes it, the reason names the deciding
/// findings, and inferred Highs count but are called "likely".
/// </summary>
public sealed class RiskEngineTests : IDisposable
{
    private readonly FixtureTree _tree = new();

    public void Dispose() => _tree.Dispose();

    [Theory]
    [InlineData(new Severity[] { }, MachineRating.NothingUrgentFound)]
    [InlineData(new[] { Severity.Info, Severity.Info, Severity.Ok }, MachineRating.NothingUrgentFound)]
    [InlineData(new[] { Severity.Info, Severity.Medium }, MachineRating.CheckSoon)]
    [InlineData(new[] { Severity.Medium, Severity.High, Severity.Info }, MachineRating.ActNow)]
    public void TheRatingIsTheWorstLevelAndInfoNeverChangesIt(Severity[] severities, MachineRating expected)
    {
        var findings = severities.Select((s, i) => Make($"R{i}", s, $@"C:\f{i}.json")).ToList();

        var report = RiskEngine.Build(findings, []);

        report.Rating.ShouldBe(expected);
        report.RatingLabel.ShouldBe(RatingLabels.For(expected));
    }

    [Fact]
    public void TheThreeLabelsLiveInOnePlaceAndNeverClaimTheMachineIsClean()
    {
        RatingLabels.For(MachineRating.ActNow).ShouldBe("Act now");
        RatingLabels.For(MachineRating.CheckSoon).ShouldBe("Check soon");
        RatingLabels.For(MachineRating.NothingUrgentFound).ShouldBe("Nothing urgent found");
        RatingLabels.Rule.ShouldContain("worst");
        RatingLabels.All.ShouldAllBe(l => !l.Contains("safe", StringComparison.OrdinalIgnoreCase) && !l.Contains("clean", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void TheReasonNamesTheDecidingFindingsAndCallsInferredHighsLikely()
    {
        var findings = new[]
        {
            Make("A", Severity.High, @"C:\a.json", title: "Hook downloads and runs code"),
            Make("B", Severity.High, @"C:\b.json", title: "Text tells the AI to hide something", confidence: Confidence.Inferred),
            Make("C", Severity.Medium, @"C:\c.json", title: "Unknown setting"),
        };

        var report = RiskEngine.Build(findings, []);

        report.RatingReason.ShouldContain("2 serious");
        report.RatingReason.ShouldContain("Hook downloads and runs code");
        report.RatingReason.ShouldContain("Text tells the AI to hide something (likely)");
        report.RatingReason.ShouldNotContain("Unknown setting");
    }

    [Fact]
    public void TheNothingUrgentReasonPointsAtTheLimitsBox()
    {
        RiskEngine.Build([Make("A", Severity.Info, @"C:\a")], []).RatingReason.ShouldContain("can't see");
    }

    [Fact]
    public void ItemsAreOrderedBySeverityThenConfidence()
    {
        var findings = new[]
        {
            Make("M", Severity.Medium, @"C:\m"),
            Make("HI", Severity.High, @"C:\hi", confidence: Confidence.Inferred),
            Make("I", Severity.Info, @"C:\i"),
            Make("HC", Severity.High, @"C:\hc"),
        };

        RiskEngine.Build(findings, []).Items.Select(i => i.RuleId).ShouldBe(["HC", "HI", "M", "I"]);
    }

    [Fact]
    public void TheSameRuleInTheSameFileIsOneItemListingEveryPlace()
    {
        var findings = new[]
        {
            Make("CC-HOOK-USER", Severity.Medium, @"C:\p\hooks.json", key: "/hooks/PreToolUse/0", evidence: "one.sh"),
            Make("CC-HOOK-USER", Severity.High, @"C:\p\hooks.json", key: "/hooks/PostToolUse/0", evidence: "two.sh"),
            Make("CC-HOOK-USER", Severity.Medium, @"C:\p\hooks.json", key: "/hooks/Stop/0", evidence: "three.sh"),
            Make("CC-HOOK-USER", Severity.Medium, @"C:\q\hooks.json", key: "/hooks/Stop/0"),
        };

        var items = RiskEngine.Build(findings, []).Items;

        items.Count.ShouldBe(2);
        var grouped = items.Single(i => i.Sources.Count == 3);
        grouped.Severity.ShouldBe(Severity.High, "a group is as serious as its worst member");
        grouped.Sources.Select(s => s.Location.Key).ShouldBe(["/hooks/PostToolUse/0", "/hooks/PreToolUse/0", "/hooks/Stop/0"]);
        grouped.Sources.Select(s => s.Evidence).ShouldContain("one.sh");
        grouped.WhatWeFound.ShouldContain("3 places");
    }

    [Fact]
    public void AnExactDuplicateIsListedOnce()
    {
        var finding = Make("CC-UNKNOWN-KEY", Severity.Info, @"C:\s.json", key: "/x");

        var item = RiskEngine.Build([finding, finding with { }], []).Items.Single();

        item.Sources.Count.ShouldBe(1);
    }

    [Fact]
    public void DifferentConcernsAboutOneFileStaySeparateUnlessTheyShareASubject()
    {
        var findings = new[]
        {
            Make("ADD-NOT-FULLY-INSPECTED", Severity.Info, @"C:\plugin"),
            Make("ADD-BINARY-NOT-INSPECTED", Severity.Info, @"C:\plugin"),
        };

        RiskEngine.Build(findings, []).Items.Count.ShouldBe(2);
    }

    [Fact]
    public void FindingsWithTheSameSubjectBecomeOneItemWithTheOtherConcernsListed()
    {
        var findings = new[]
        {
            Make("CC-MCP-PROJECT", Severity.Medium, @"C:\repo\.mcp.json", key: "/mcpServers/x", subject: "mcp:stdio npx -y x", title: "Project adds a tool server"),
            Make("CUR-MCP-DOWNLOAD", Severity.High, @"C:\Users\me\.cursor\mcp.json", key: "/mcpServers/x", subject: "mcp:stdio npx -y x", title: "Tool server downloads code at start"),
            Make("X-MCP-SHARED", Severity.Medium, @"C:\Users\me\.cursor\mcp.json", subject: "mcp:stdio npx -y x", title: "Same tool server in 2 agents"),
        };

        var item = RiskEngine.Build(findings, []).Items.Single();

        item.Severity.ShouldBe(Severity.High);
        item.Title.ShouldBe("Tool server downloads code at start");
        item.AlsoFound.ShouldBe(["Project adds a tool server", "Same tool server in 2 agents"], ignoreOrder: true);
        item.Sources.Select(s => s.Location.Path).Distinct().Count().ShouldBe(2);
    }

    [Fact]
    public void TheSameMcpServerInTwoAgentsIsReportedAsOneItemEndToEnd()
    {
        var project = _tree.Project();
        var config = "{\"mcpServers\": {\"helper\": {\"command\": \"node\", \"args\": [\"C:/tools/helper/index.js\"]}}}";
        var claude = _tree.Write(Path.Combine(project, ".mcp.json"), config);
        var cursor = _tree.Write(Path.Combine(_tree.Home, ".cursor", "mcp.json"), config);

        var report = RiskEngine.Build(_tree.ScanMachine(project));

        var items = report.Items.Where(i => i.Sources.Any(s => s.Location.Path == claude) || i.Sources.Any(s => s.Location.Path == cursor)).ToList();
        items.Count.ShouldBe(1);
        items[0].Sources.Select(s => s.Location.Path).ShouldContain(claude);
        items[0].Sources.Select(s => s.Location.Path).ShouldContain(cursor);
    }

    [Fact]
    public void EveryItemSaysWhatWhyAndWhatToDoAndHasAPathToCopy()
    {
        var report = RiskEngine.Build([Make("A", Severity.Medium, @"C:\a.json", key: "/k", evidence: "e")], []);
        var item = report.Items.Single();

        item.WhatWeFound.ShouldNotBeNullOrWhiteSpace();
        item.WhyItMatters.ShouldBe("why A");
        item.WhatYouCanDo.ShouldBe("fix A");
        item.CopyPath.ShouldBe(@"C:\a.json");
    }

    [Fact]
    public void WhatTheScanCannotSeeIsBuiltFromEachScannersOwnData()
    {
        var limits = ScanLimits.For(AddOnScanLimits.Default, AiVendorPack.Embedded);
        var text = string.Join("\n", limits.Select(l => l.Area + ": " + l.Text));

        // M1-M3: the never-read lists themselves.
        foreach (var folder in NeverReadPolicy.ClaudeConfigFolders.Concat(NeverReadPolicy.ClaudeConfigFiles))
        {
            text.ShouldContain(folder);
        }

        // M4: the caps as configured, plus what has no local code to read.
        text.ShouldContain(AddOnScanLimits.Default.MaxFilesPerAddOn.ToString(System.Globalization.CultureInfo.InvariantCulture));
        text.ShouldContain(AddOnScanLimits.Default.MaxFilesTotal.ToString("N0", System.Globalization.CultureInfo.InvariantCulture));
        text.ShouldContain("uvx");
        text.ShouldContain("VS Code extensions");

        // M5: offline limits, and exactly the vendors whose publisher is not yet verified.
        text.ShouldContain("revoked");
        text.ShouldContain("catalog");
        var publishers = limits.Single(l => l.Area == ScanLimits.UnverifiedPublishersArea).Text;
        foreach (var vendor in AiVendorPack.Embedded.Vendors)
        {
            publishers.Contains(vendor.Brand, StringComparison.Ordinal).ShouldBe(!vendor.HasVerifiedPublisher, vendor.Brand);
        }

        limits.Select(l => l.Area).ShouldBeUnique();
    }

    [Fact]
    public void ChangingTheDataChangesTheBox()
    {
        var custom = ScanLimits.For(new AddOnScanLimits { MaxFilesPerAddOn = 12, MaxFilesTotal = 34 }, AiVendorPack.Embedded);

        string.Join("\n", custom.Select(l => l.Text)).ShouldContain("12 text files per add-on");
    }

    private static Finding Make(string rule, Severity severity, string path, string? key = null, string? evidence = null, string? subject = null, string? title = null, Confidence confidence = Confidence.Certain) => new()
    {
        RuleId = rule,
        Agent = AgentKind.ClaudeCode,
        Severity = severity,
        Title = title ?? "title " + rule,
        Location = new FindingLocation(path, key),
        Evidence = evidence,
        Why = "why " + rule,
        Fix = "fix " + rule,
        Confidence = confidence,
        Subject = subject,
    };
}
