using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Ravionix.AIGuard.Core.Tests.Fuzz;

/// <summary>What one input may cost. Stated per target in the tests and in the design note.</summary>
public sealed record FuzzLimits(TimeSpan PerInput, long AllocatedBytesPerInput)
{
    public static FuzzLimits Parser { get; } = new(TimeSpan.FromSeconds(5), 64L * 1024 * 1024);

    public static FuzzLimits Scanner { get; } = new(TimeSpan.FromSeconds(10), 256L * 1024 * 1024);
}

/// <summary>
/// Mutation fuzzing for every parser of untrusted input (M7a). Each seed is fed whole, then at every
/// truncation (strided above 4,096 lengths), then through seeded random mutations: byte flips,
/// structural tokens from a per-format dictionary, deletions, duplications, deep repetition and
/// random blocks. Pass means no unexpected exception, and each input stays inside its time and
/// allocation bound. CI uses fixed seeds and <see cref="DefaultRounds"/>. For a longer local run, set AIGUARD_FUZZ=long
/// (<see cref="LongFactor"/> times the rounds), or AIGUARD_FUZZ_ROUNDS, optionally with AIGUARD_FUZZ_SEED. A failure
/// message carries the input in base64, and the input is saved under artifacts/fuzz-crashers/&lt;target&gt;/ (F22b),
/// ready to move into Fixtures/Fuzz/&lt;target&gt;/ as a regression case. F22b's properties are in
/// <see cref="PropertyFuzzTests"/>.
/// </summary>
public static class FuzzHarness
{
    public const int DefaultRounds = 300;

    private static readonly byte[][] Tokens =
    [
        "{"u8.ToArray(), "}"u8.ToArray(), "["u8.ToArray(), "]"u8.ToArray(), "\""u8.ToArray(), "\\"u8.ToArray(), ":"u8.ToArray(), ","u8.ToArray(),
        "="u8.ToArray(), "\n"u8.ToArray(), "\r"u8.ToArray(), "\t"u8.ToArray(), [0], [0xEF, 0xBB, 0xBF], [0xC0, 0x80], [0xED, 0xA0, 0x80], [0xF4, 0x90, 0x80, 0x80],
        [0xFF], "/*"u8.ToArray(), "//"u8.ToArray(), "#"u8.ToArray(), "'''"u8.ToArray(), "\"\"\""u8.ToArray(), "[["u8.ToArray(), "]]"u8.ToArray(), "---"u8.ToArray(),
        "- "u8.ToArray(), ": "u8.ToArray(), "&a "u8.ToArray(), "*a"u8.ToArray(), "!!binary "u8.ToArray(), "\\u0000"u8.ToArray(), "\\uD800"u8.ToArray(), "1e999999"u8.ToArray(),
        "-0"u8.ToArray(), "true"u8.ToArray(), "null"u8.ToArray(), "‮"u8.ToArray(), "\U000E0049"u8.ToArray(), "%windir%"u8.ToArray(), "..\\"u8.ToArray(), "\\\\?\\"u8.ToArray(),
    ];

    /// <summary>F22b: AIGUARD_FUZZ=long runs this many times the normal rounds (AIGUARD_FUZZ_ROUNDS still wins).</summary>
    public const int LongFactor = 50;

    public static bool LongRun => string.Equals(Environment.GetEnvironmentVariable("AIGUARD_FUZZ"), "long", StringComparison.OrdinalIgnoreCase);

    public static int Rounds(int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable("AIGUARD_FUZZ_ROUNDS"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var rounds) && rounds > 0
            ? rounds
            : LongRun ? fallback * LongFactor : fallback;

    public static int Seed(int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable("AIGUARD_FUZZ_SEED"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var seed) ? seed : fallback;

    /// <summary>
    /// F22b.1: a long run lets the rule packs' matcher caches go (<see cref="Core.Memory.RuleCaches.Release"/>) after
    /// this many inputs, counted across runs. NonBacktracking matchers keep a cache that grows with every new text, about
    /// 6 KB an input, and the first long run was stopped for low memory after 11.5 hours. The normal suite never
    /// releases, so it never races a parallel test.
    /// </summary>
    public const int LongReleaseEvery = 2000;

    /// <summary>F22b.1: at most this many failures are kept with their input; the rest are counted (all are saved).</summary>
    public const int MaxFailuresKept = 100;

    private static long _inputs;

    /// <summary>Runs every truncation and random mutation of <paramref name="seed"/>; returns the failures.</summary>
    public static List<string> Run(string name, byte[] seed, Action<byte[]> target, FuzzLimits limits, Func<Exception, bool>? expected = null, int seedValue = 1, int rounds = DefaultRounds, bool truncations = true, int? releaseEvery = null)
    {
        ArgumentNullException.ThrowIfNull(seed);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(limits);

        var failures = new List<string>();
        var dropped = 0;
        var every = releaseEvery ?? (LongRun ? LongReleaseEvery : 0);
        Try(seed, "warm-up");

        var hung = false;
        var stride = Math.Max(1, seed.Length / 4096);
        for (var length = 0; truncations && length < seed.Length && !hung; length += stride)
        {
            Check(seed[..length], $"truncated to {length}");
        }

        var random = new Random(Seed(seedValue));
        for (var round = 0; round < Rounds(rounds) && !hung; round++)
        {
            Check(Mutate(seed, random), $"mutation {round}");
        }

        if (dropped > 0)
        {
            failures.Add($"{name}: {dropped} more failing input(s), saved under artifacts/fuzz-crashers but not listed.");
        }

        return failures;

        void Fail(string failure)
        {
            if (failures.Count < MaxFailuresKept)
            {
                failures.Add(failure);
            }
            else
            {
                dropped++;
            }
        }

        void Check(byte[] input, string how)
        {
            // The rebuild after a release takes over a second, so it happens in an untimed warm-up, not in an input.
            if (every > 0 && Interlocked.Increment(ref _inputs) % every == 0)
            {
                Core.Memory.RuleCaches.Release();
                Try(seed, "warm-up after releasing the rule caches");
            }

            // Each input runs on its own background thread so a hang is reported, not waited on forever.
            string? error = null;
            long allocated = 0;
            var clock = Stopwatch.StartNew();
            var worker = new Thread(() =>
            {
                var before = GC.GetAllocatedBytesForCurrentThread();
                error = Try(input, how);
                allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            }, maxStackSize: 16 * 1024 * 1024)
            { IsBackground = true };
            worker.Start();
            var watchdog = TimeSpan.FromTicks(Math.Max(limits.PerInput.Ticks * 10, TimeSpan.FromSeconds(10).Ticks));
            if (!worker.Join(watchdog))
            {
                hung = true;
                Fail($"{name} {how}: HANG, no result after {watchdog.TotalSeconds} s.{Saved(name, input)} Input: {Sample(input)}");
                return;
            }

            clock.Stop();

            if (error is not null)
            {
                Fail($"{name} {how}: {error}{Saved(name, input)}");
            }
            else if (clock.Elapsed > limits.PerInput)
            {
                Fail($"{name} {how}: took {clock.ElapsedMilliseconds} ms, limit {limits.PerInput.TotalMilliseconds} ms.{Saved(name, input)} Input: {Sample(input)}");
            }
            else if (allocated > limits.AllocatedBytesPerInput)
            {
                Fail($"{name} {how}: allocated {allocated / 1024 / 1024} MB, limit {limits.AllocatedBytesPerInput / 1024 / 1024} MB.{Saved(name, input)} Input: {Sample(input)}");
            }
        }

        string? Try(byte[] input, string how)
        {
            try
            {
                target(input);
                return null;
            }
#pragma warning disable CA1031 // A fuzz harness reports every exception rather than letting one stop the run.
            catch (Exception ex) when (expected?.Invoke(ex) != true)
#pragma warning restore CA1031
            {
                return $"{ex.GetType().Name}: {ex.Message.Split('\n')[0]} Input: {Sample(input)}";
            }
#pragma warning disable CA1031
            catch (Exception)
#pragma warning restore CA1031
            {
                return null;
            }
        }
    }

    /// <summary>Formats failures for an assertion message: the first few, and how many in all.</summary>
    public static string Report(List<string> failures) =>
        $"{failures.Count} failing input(s):\n" + string.Join("\n", failures.Take(5));

    /// <summary>
    /// F22b: a failing input is also saved under artifacts/fuzz-crashers/&lt;target&gt;/ (git-ignored), ready to move
    /// into Fixtures/Fuzz/&lt;target&gt;/ as a regression case. Saving is best effort and never hides the failure.
    /// </summary>
    private static string Saved(string name, byte[] input)
    {
        try
        {
            var folder = Architecture.Repo.At("artifacts", "fuzz-crashers", string.Concat(name.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' ? c : '-')));
            Directory.CreateDirectory(folder);
            var file = Path.Combine(folder, Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(input))[..16] + ".bin");
            File.WriteAllBytes(file, input);
            return $" Saved: {file}.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return string.Empty;
        }
    }

    private static string Sample(byte[] input) => input.Length <= 2048 ? Convert.ToBase64String(input) : $"({input.Length} bytes) " + Convert.ToBase64String(input[..2048]);

    private static byte[] Mutate(byte[] seed, Random random)
    {
        var data = new List<byte>(seed);
        var edits = 1 + random.Next(4);
        for (var i = 0; i < edits; i++)
        {
            var at = data.Count == 0 ? 0 : random.Next(data.Count);
            switch (random.Next(7))
            {
                case 0 when data.Count > 0:
                    data[at] = (byte)random.Next(256);
                    break;
                case 1:
                    data.InsertRange(at, Tokens[random.Next(Tokens.Length)]);
                    break;
                case 2 when data.Count > 0:
                    data.RemoveRange(at, Math.Min(data.Count - at, 1 + random.Next(16)));
                    break;
                case 3 when data.Count > 0:
                    var length = Math.Min(data.Count - at, 1 + random.Next(64));
                    data.InsertRange(at, data.GetRange(at, length));
                    break;
                case 4:
                    var token = Tokens[random.Next(6)];
                    var repeat = new byte[token.Length * (100 + random.Next(4000))];
                    for (var j = 0; j < repeat.Length; j++)
                    {
                        repeat[j] = token[j % token.Length];
                    }

                    data.InsertRange(at, repeat);
                    break;
                case 5:
                    var block = new byte[1 + random.Next(256)];
                    random.NextBytes(block);
                    data.InsertRange(at, block);
                    break;
                default:
                    data.InsertRange(at, Encoding.UTF8.GetBytes(new string((char)random.Next(0x20, 0x7F), 1 + random.Next(8))));
                    break;
            }
        }

        return [.. data];
    }
}
