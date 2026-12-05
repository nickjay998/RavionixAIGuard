# Code copied from RavionixGuard

The brief says proven code may be copied in from RavionixGuard (repo code name SentinelGuard,
`E:\AI-PROJECTS-rescue-2026-09-26\SentinelGuard`), never referenced across repos, and that the
source commit is recorded. Each copied file also carries a header comment with the same details.

RavionixGuard HEAD at copy time: `5f2625100c84dd5ed4f3713a53be24d4edd0fe6e` (2026-10-08). The commit
listed per file is the last commit that touched that file.

| AI Guard file | Source file | Source commit | Changes |
|---|---|---|---|
| `src/Ravionix.AIGuard.Core/Results/Result.cs` | `src/SentinelGuard.Core/Results/Result.cs` | `6c350acdf8058d500d31f9a3a8423b58f974c467` | Namespace; doc comment no longer mentions IPC |
| `src/Ravionix.AIGuard.Core/Text/EntropyStatistics.cs` | `src/SentinelGuard.Core/Scanning/EntropyStatistics.cs` | `548cc97fa4d712da5411c5a3af242633a2a4f2c6` | Namespace |
| `src/Ravionix.AIGuard.Core/Text/EntropyCalculator.cs` | `src/SentinelGuard.Scanning/EntropyCalculator.cs` | `548cc97fa4d712da5411c5a3af242633a2a4f2c6` | Namespace |
| `tests/.../Text/EntropyCalculatorTests.cs` | `tests/SentinelGuard.Scanning.Tests/EntropyAndTypeTests.cs` (`EntropyCalculatorTests` class only) | `548cc97fa4d712da5411c5a3af242633a2a4f2c6` | Namespace; `SyntheticSection.HighEntropy` replaced by a seeded `Random` fill |
| `Directory.Build.props`, `BannedSymbols.txt`, `.github/workflows/ci.yml` | same names at repo root / `.github/workflows` | `5f26251` | Pattern only: same analyzer settings and SHA-pinned actions. Ban list extended with network and process types. Service-install job and coverage script dropped |

## Adapted in M1 (rules carried over, code rewritten)

| AI Guard file | Adapted from | Source commit | What carried over |
|---|---|---|---|
| `src/Ravionix.AIGuard.Core/IO/SafeFileReader.cs` | `src/SentinelGuard.Scanning/BoundedFileReader.cs` | `548cc97fa4d712da5411c5a3af242633a2a4f2c6` | Length checked before reading; fixed caps; nothing allocated at a size the file declares; a short read is a failure, not partial data. Rewritten for small text configs instead of PE random access. |
| `src/Ravionix.AIGuard.Core/IO/SafeDirectoryLister.cs` | `src/SentinelGuard.Scanning/DirectoryWalker.cs` | `548cc97fa4d712da5411c5a3af242633a2a4f2c6` | One level per listing so depth is exact; reparse points recorded and never entered; access-denied recorded and the walk goes on; hard entry cap. The scan-pipeline types (`ScanTarget`, `IScanFileOpener`, `ScanLimits`) were not carried over. |

## Not copied yet

| Component | Why not |
|---|---|
| Authenticode verifier, YARA worker, definition packages, process query | Needed from M4/M5 on. Copied at that milestone so the source commit recorded is the one actually used. |
