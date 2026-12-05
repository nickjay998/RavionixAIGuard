# CLAUDE.md — Ravionix AI Guard

Read `PROJECT-BRIEF.md` first. The research report it points to holds the milestone plan (M0–M8).
The Advisor session reviews every merge; report branch, commit, tests pass/fail/skip, what changed
and open questions. The owner pushes. Never push, and never create remote repos without the owner.

## Hard rules (product promises; a change that weakens one is a bug)

- Never read conversation content. Paths on the never-read list (`docs/design-note.md` §6) are
  refused by the file reader itself, not by callers remembering to skip them.
- Never hold, log, display or write a full secret. Mask at the point of reading. Every finding also
  passes through `SecretDetector.Redact` before output; keep it that way for new scanners.
- Never write to any file the scanner inspects, except a user-confirmed fix through the Ravionix.AIGuard.Fix assembly (Desktop only). Never start a process. Never touch the network.
  `BannedSymbols.txt` and `Architecture/PromiseArchitectureTests.cs` enforce the last two.
- Every finding carries location (path + key), reason and a suggested fix.
- All input is hostile: cap sizes, refuse reparse points, follow no links, tolerate malformed data,
  and treat a parser failure as a finding, not a crash.

## Engineering

- .NET 10 / C#, warnings as errors, central package management, `dotnet format` clean.
- Test-first for every parser and rule, with fixture files under `tests/*/Fixtures/`, including
  malformed and hostile ones. Fixture secrets are fake and obviously so.
- Inject `TimeProvider`; no `DateTime.Now`.
- Small branches; merge to `main` only when the full suite passes.
- Code copied from RavionixGuard keeps a header comment naming the source file and commit, and is
  listed in `docs/copied-code.md`.
- The user-visible product name is `Core/Product.cs` `Product.DisplayName` only (it may become
  "RAVIONIX Guard"). Never write the name elsewhere in `src/`; a test enforces it.
- `src/Ravionix.AIGuard.Native/NativeMethods.txt` is a reviewed allow-list. Adding a Win32 function
  is a design change for the Advisor, never a quick fix.
- Fixture text with download-and-run strings goes in files written with the editor, not on a
  shell command line (antivirus blocks the shell).
- Before relying on an agent's config path or key, check it against the vendor's current docs and
  cite the URL in `docs/design-note.md`. Unknown keys are reported, never fatal.
