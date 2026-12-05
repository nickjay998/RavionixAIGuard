// Copied from RavionixGuard (SentinelGuard) src/SentinelGuard.Scanning/EntropyCalculator.cs at commit 548cc97fa4d712da5411c5a3af242633a2a4f2c6.
namespace Ravionix.AIGuard.Core.Text;

/// <summary>
/// Shannon entropy over a byte stream.
/// <para>
/// Streamed through a fixed block rather than buffered, because the input is untrusted and its
/// declared size is not a promise. A 4 GB file must cost the same memory as a 4 KB one.
/// </para>
/// </summary>
public static class EntropyCalculator
{
    /// <summary>Entropy of a byte span. Pure, so the arithmetic is testable against known values.</summary>
    public static EntropyStatistics Measure(ReadOnlySpan<byte> data)
    {
        var counts = new long[256];

        foreach (var b in data)
        {
            counts[b]++;
        }

        return FromCounts(counts, data.Length, sampled: false);
    }

    /// <summary>
    /// Entropy over at most <paramref name="maxBytes"/> from the current stream position.
    /// <para>
    /// A short read is not an error: a file can be truncated underneath us, and a figure over what
    /// was actually readable is more useful than a failure. The result records how much was
    /// measured so the number is never mistaken for a whole-file total.
    /// </para>
    /// </summary>
    public static async Task<EntropyStatistics> MeasureAsync(
        Stream stream,
        long maxBytes,
        int blockBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(blockBytes);

        var counts = new long[256];
        var buffer = new byte[blockBytes];
        long total = 0;
        var sampled = false;

        while (total < maxBytes)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var want = (int)Math.Min(buffer.Length, maxBytes - total);
            var read = await stream.ReadAsync(buffer.AsMemory(0, want), cancellationToken).ConfigureAwait(false);

            if (read == 0)
            {
                break;
            }

            for (var i = 0; i < read; i++)
            {
                counts[buffer[i]]++;
            }

            total += read;
        }

        if (total >= maxBytes)
        {
            // There may be more file left. Peek one byte rather than trusting a declared length.
            var probe = new byte[1];
            sampled = await stream.ReadAsync(probe.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) > 0;
        }

        return FromCounts(counts, total, sampled);
    }

    private static EntropyStatistics FromCounts(long[] counts, long total, bool sampled)
    {
        if (total == 0)
        {
            // An empty file has no information content. Reporting 0 is correct and is distinct
            // from failing to measure, which the caller reports as an absent EntropyStatistics.
            return new EntropyStatistics
            {
                Value = 0,
                BytesMeasured = 0,
                Sampled = false,
                DistinctByteValues = 0,
            };
        }

        double entropy = 0;
        var distinct = 0;

        foreach (var count in counts)
        {
            if (count == 0)
            {
                continue;
            }

            distinct++;
            var p = (double)count / total;
            entropy -= p * Math.Log2(p);
        }

        return new EntropyStatistics
        {
            // Clamped because floating-point accumulation over millions of terms can land a
            // hair outside [0, 8], and a reported 8.0000000001 invites a bug report, not a fix.
            Value = Math.Round(Math.Clamp(entropy, 0, 8), 4),
            BytesMeasured = total,
            Sampled = sampled,
            DistinctByteValues = distinct,
        };
    }
}
