// Copied from RavionixGuard (SentinelGuard) src/SentinelGuard.Core/Scanning/EntropyStatistics.cs at commit 548cc97fa4d712da5411c5a3af242633a2a4f2c6.
namespace Ravionix.AIGuard.Core.Text;

/// <summary>
/// Shannon entropy over the file's bytes, in bits per byte (0 to 8).
/// <para>
/// Entropy is a measurement, not a verdict. Compressed archives, encrypted containers, media files,
/// and legitimately packed installers all sit near 8.0; so does a packed dropper. It is reported as
/// a number, and any conclusion drawn from it is a separate, evidenced indicator.
/// </para>
/// </summary>
public sealed record EntropyStatistics
{
    /// <summary>Entropy over the bytes actually read, in bits per byte.</summary>
    public required double Value { get; init; }

    public required long BytesMeasured { get; init; }

    /// <summary>
    /// True when the file was larger than the entropy budget, so the figure describes a prefix
    /// rather than the whole file. Stated so nobody reads a sample as a total.
    /// </summary>
    public required bool Sampled { get; init; }

    /// <summary>Distinct byte values seen. A very small alphabet at high entropy is contradictory.</summary>
    public required int DistinctByteValues { get; init; }

    /// <summary>Near the theoretical maximum: compressed, encrypted, or packed.</summary>
    public bool IsHigh => Value >= 7.2;

    /// <summary>Very low: padding, sparse data, or a file consisting largely of one byte value.</summary>
    public bool IsVeryLow => Value <= 1.0;
}
