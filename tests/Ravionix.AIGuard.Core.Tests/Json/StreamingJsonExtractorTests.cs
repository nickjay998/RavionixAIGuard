using System.Text;
using Ravionix.AIGuard.Core.Json;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Json;

public sealed class StreamingJsonExtractorTests
{
    private static PathInterest GlobalConfigShape(IReadOnlyList<string> path) => path.Count switch
    {
        1 => path[0] switch { "mcpServers" => PathInterest.Capture, "projects" => PathInterest.Descend, _ => PathInterest.Skip },
        2 => PathInterest.Descend,
        3 => path[2] is "mcpServers" or "hasTrustDialogAccepted" ? PathInterest.Capture : PathInterest.Skip,
        _ => PathInterest.Skip,
    };

    private static ExtractResult Extract(string json, int chunk = int.MaxValue, int maxToken = 1 << 20, int maxCapture = 1 << 20) =>
        StreamingJsonExtractor.Extract(new ChunkedStream(Encoding.UTF8.GetBytes(json), chunk), GlobalConfigShape, 3, 64, maxToken, maxCapture);

    private static string Captured(ExtractResult result, params string[] path) =>
        Encoding.UTF8.GetString(result.Values.Single(v => v.Path.SequenceEqual(path)).Utf8.Span);

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(64)]
    public void CapturesOnlyTheWantedValuesAtAnyChunkSize(int chunk)
    {
        const string json = """
            {
              "numStartups": 5,
              "mcpServers": { "a": { "command": "npx", "args": ["-y", "x"] } },
              "projects": {
                "C:/work/app": {
                  "history": [ { "display": "SECRET PROMPT ONE" }, { "display": "SECRET PROMPT TWO" } ],
                  "mcpServers": { "b": { "command": "node" } },
                  "hasTrustDialogAccepted": true,
                  "lastCost": 1.5
                },
                "C:/work/other": { "history": [], "hasTrustDialogAccepted": false }
              },
              "tipsHistory": { "x": 1 }
            }
            """;

        var result = Extract(json, chunk);

        result.Status.ShouldBe(ExtractStatus.Ok);
        result.Values.Count.ShouldBe(4);
        Captured(result, "mcpServers").ShouldContain("\"npx\"");
        Captured(result, "projects", "C:/work/app", "mcpServers").ShouldContain("node");
        Captured(result, "projects", "C:/work/app", "hasTrustDialogAccepted").ShouldBe("true");
        Captured(result, "projects", "C:/work/other", "hasTrustDialogAccepted").ShouldBe("false");
        result.Values.Select(v => Encoding.UTF8.GetString(v.Utf8.ToArray())).ShouldAllBe(text => !text.Contains("SECRET PROMPT"));
    }

    [Fact]
    public void OffsetsPointAtTheValueInTheFile()
    {
        const string json = "{\"x\": [1,2,3], \"mcpServers\": {\"a\": {}}}";
        var result = Extract(json, chunk: 3);

        var value = result.Values.Single();
        json.Substring((int)value.Offset, value.Utf8.Length).ShouldBe("{\"a\": {}}");
    }

    [Fact]
    public void AByteOrderMarkIsSkipped()
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("{\"mcpServers\":{}}")).ToArray();
        var result = StreamingJsonExtractor.Extract(new ChunkedStream(bytes, 2), GlobalConfigShape, 3, 64, 1 << 20, 1 << 20);

        result.Status.ShouldBe(ExtractStatus.Ok);
        result.Values.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("{\"mcpServers\": {\"a\": ")]
    [InlineData("{\"projects\": {\"p\": {\"history\": [1,2")]
    [InlineData("{\"a\": tru}")]
    [InlineData("")]
    public void TruncatedOrBrokenInputIsMalformed(string json)
    {
        Extract(json, chunk: 4).Status.ShouldBe(ExtractStatus.Malformed);
    }

    [Fact]
    public void DeepNestingInASkippedRegionIsStillBounded()
    {
        var json = "{\"projects\": {\"p\": {\"history\": " + new string('[', 200) + new string(']', 200) + "}}}";
        Extract(json, chunk: 16).Status.ShouldBe(ExtractStatus.TooDeep);
    }

    [Fact]
    public void AWantedValueOverTheCaptureLimitIsReportedNotRead()
    {
        var big = new string('x', 10_000);
        var json = $"{{\"mcpServers\": {{\"a\": {{\"command\": \"{big}\"}}}}, \"projects\": {{\"p\": {{\"hasTrustDialogAccepted\": true}}}}}}";

        var result = Extract(json, chunk: 512, maxToken: 50_000, maxCapture: 1_000);

        result.Status.ShouldBe(ExtractStatus.Ok);
        result.OversizedValues.ShouldContain(p => p.Count == 1 && p[0] == "mcpServers");
        result.Values.Single().Path.ShouldBe(["projects", "p", "hasTrustDialogAccepted"]);
    }

    [Fact]
    public void ASingleTokenOverTheMemoryBudgetStopsTheReadSafely()
    {
        var json = $"{{\"projects\": {{\"p\": {{\"history\": \"{new string('y', 300_000)}\"}}}}}}";

        var result = Extract(json, chunk: 4096, maxToken: 100_000, maxCapture: 10_000);

        result.Status.ShouldBe(ExtractStatus.TokenTooLarge);
    }

    [Fact]
    public void ManySmallHistoryEntriesUseBoundedMemory()
    {
        // About 40 MB of history: two hundred thousand prompts. The extractor must not grow with it.
        var file = Path.Combine(Path.GetTempPath(), $"aiguard-big-{Guid.NewGuid():N}.json");
        try
        {
            using (var writer = new StreamWriter(file, false, new UTF8Encoding(false)))
            {
                writer.Write("{\"projects\": {\"C:/p\": {\"history\": [");
                for (var i = 0; i < 200_000; i++)
                {
                    if (i > 0)
                    {
                        writer.Write(',');
                    }

                    writer.Write($"{{\"display\": \"CANARY-HISTORY-{i} {new string('z', 160)}\", \"pastedContents\": {{}}}}");
                }

                writer.Write("], \"mcpServers\": {\"s\": {\"command\": \"node\"}}}}, \"mcpServers\": {}}");
            }

            using var stream = File.OpenRead(file);
            GC.Collect();
            var before = GC.GetAllocatedBytesForCurrentThread();

            var result = StreamingJsonExtractor.Extract(stream, GlobalConfigShape, 3, 64, 4 << 20, 1 << 20);

            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            result.Status.ShouldBe(ExtractStatus.Ok);
            result.Values.Count.ShouldBe(2);
            new FileInfo(file).Length.ShouldBeGreaterThan(35_000_000);
            allocated.ShouldBeLessThan(4_000_000, "memory must not grow with the history");
        }
        finally
        {
            File.Delete(file);
        }
    }

    /// <summary>A stream that hands out at most <c>chunk</c> bytes per read, to exercise buffer boundaries.</summary>
    private sealed class ChunkedStream(byte[] data, int chunk) : MemoryStream(data, writable: false)
    {
        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(count, chunk));

        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(buffer.Length, chunk)]);
    }
}
