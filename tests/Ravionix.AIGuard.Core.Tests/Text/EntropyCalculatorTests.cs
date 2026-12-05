// Copied from RavionixGuard (SentinelGuard) tests/SentinelGuard.Scanning.Tests/EntropyAndTypeTests.cs (EntropyCalculatorTests only)
// at commit 548cc97fa4d712da5411c5a3af242633a2a4f2c6. SyntheticSection.HighEntropy replaced with a seeded Random fill.
using Ravionix.AIGuard.Core.Text;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Text;

/// <summary>
/// Entropy arithmetic, checked against values that can be derived by hand.
/// <para>
/// The figure feeds an indicator, and an indicator built on arithmetic nobody verified is a
/// confident-sounding guess. These cases are chosen because their answers are known exactly.
/// </para>
/// </summary>
public sealed class EntropyCalculatorTests
{
    [Fact]
    public void AllOneValueIsZeroBitsPerByte()
    {
        // A single symbol carries no information: -1 * log2(1) = 0.
        EntropyCalculator.Measure(new byte[4096]).Value.ShouldBe(0);
    }

    [Fact]
    public void TwoEquallyLikelyValuesIsExactlyOneBit()
    {
        var data = new byte[4096];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 2);
        }

        EntropyCalculator.Measure(data).Value.ShouldBe(1.0, 0.0001);
    }

    [Fact]
    public void FourEquallyLikelyValuesIsExactlyTwoBits()
    {
        var data = new byte[4096];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 4);
        }

        EntropyCalculator.Measure(data).Value.ShouldBe(2.0, 0.0001);
    }

    [Fact]
    public void EveryByteValueEquallyLikelyIsTheMaximumEightBits()
    {
        var data = new byte[256 * 16];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 256);
        }

        var result = EntropyCalculator.Measure(data);

        result.Value.ShouldBe(8.0, 0.0001);
        result.DistinctByteValues.ShouldBe(256);
        result.IsHigh.ShouldBeTrue();
    }

    [Fact]
    public void EmptyInputIsZeroAndNotAFailure()
    {
        var result = EntropyCalculator.Measure([]);

        result.Value.ShouldBe(0);
        result.BytesMeasured.ShouldBe(0);
        result.DistinctByteValues.ShouldBe(0);
        result.Sampled.ShouldBeFalse();
    }

    [Fact]
    public void ValueIsAlwaysWithinTheTheoreticalRange()
    {
        // Floating-point accumulation over many terms can land a hair outside [0, 8]; a reported
        // 8.0000000001 invites a bug report rather than a fix.
        for (var seed = 0; seed < 20; seed++)
        {
            var data = HighEntropy(64 * 1024, seed);
            var value = EntropyCalculator.Measure(data).Value;

            value.ShouldBeGreaterThanOrEqualTo(0);
            value.ShouldBeLessThanOrEqualTo(8);
        }
    }

    [Fact]
    public async Task StreamedMeasurementMatchesTheInMemoryOne()
    {
        var data = HighEntropy(200_000, seed: 7);

        using var stream = new MemoryStream(data, writable: false);
        var streamed = await EntropyCalculator.MeasureAsync(stream, long.MaxValue, 4096, CancellationToken.None);

        streamed.Value.ShouldBe(EntropyCalculator.Measure(data).Value, 0.0001);
        streamed.BytesMeasured.ShouldBe(data.Length);
        streamed.Sampled.ShouldBeFalse();
    }

    /// <summary>
    /// Beyond the budget the figure describes a prefix, and the result must say so. A sample
    /// reported as a total is a number that means something other than what it claims.
    /// </summary>
    [Fact]
    public async Task ExceedingTheBudgetIsReportedAsSampled()
    {
        var data = HighEntropy(100_000, seed: 3);

        using var stream = new MemoryStream(data, writable: false);
        var result = await EntropyCalculator.MeasureAsync(stream, 10_000, 4096, CancellationToken.None);

        result.Sampled.ShouldBeTrue();
        result.BytesMeasured.ShouldBe(10_000);
    }

    [Fact]
    public async Task ABudgetLargerThanTheFileIsNotReportedAsSampled()
    {
        using var stream = new MemoryStream(new byte[500], writable: false);
        var result = await EntropyCalculator.MeasureAsync(stream, 10_000, 4096, CancellationToken.None);

        result.Sampled.ShouldBeFalse();
        result.BytesMeasured.ShouldBe(500);
    }

    [Fact]
    public async Task CancellationIsObserved()
    {
        using var stream = new MemoryStream(new byte[1024 * 1024], writable: false);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Should.ThrowAsync<OperationCanceledException>(
            () => EntropyCalculator.MeasureAsync(stream, long.MaxValue, 4096, cts.Token));
    }

    [Fact]
    public void RejectsNonsenseArguments()
    {
        using var stream = new MemoryStream();

        Should.Throw<ArgumentNullException>(() => EntropyCalculator.MeasureAsync(null!, 1, 1, CancellationToken.None));
        Should.Throw<ArgumentOutOfRangeException>(() => EntropyCalculator.MeasureAsync(stream, 0, 1, CancellationToken.None));
        Should.Throw<ArgumentOutOfRangeException>(() => EntropyCalculator.MeasureAsync(stream, 1, 0, CancellationToken.None));
    }

    private static byte[] HighEntropy(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }
}
