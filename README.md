# Ravionix AI Guard

**See what your AI agents can do, and what they're doing.**

A local-only Windows app that finds the AI agents on a PC (Claude Code, Claude Desktop, Cursor,
VS Code + Copilot and others), reads what they are allowed to do, judges the risk and explains it in
plain English.

> **Free preview, open source.** AI Guard is a free, open-source project by Nick J., still in active development.
> Expect rough edges, and please [report bugs](../../issues). Download builds only from this repo's
> [Releases](../../releases) or ravionix.com. Preview builds aren't code-signed yet, so Windows SmartScreen may warn
> you before the first run.

## Promises

1. Never reads AI conversation content, prompts or history.
2. Never displays or logs a full secret (provider, prefix and last four characters only).
3. Never changes a setting without your OK. Every fix shows you the change first and can be undone.
4. Nothing leaves the PC: no telemetry, no cloud calls, no update check in v1.
5. Every finding says where it was found, why it matters and what to do.
6. Everything it reads is treated as hostile: size-capped, parsed safely, never executed.

Promises 4 and 6 are enforced at build time (`BannedSymbols.txt`) and by architecture tests.

## Security

Found a vulnerability in AI Guard? Please email **security@ravionix.com** (not a public issue). See
[SECURITY.md](SECURITY.md) for what to include, how soon we answer, safe harbour for good-faith research, and what is
out of scope.

## Layout

| Path | What |
|---|---|
| `src/Ravionix.AIGuard.Core` | Discovery, parsers, rules, scoring. No UI dependency. |
| `src/Ravionix.AIGuard.Cli` | `aiguard` command-line host |
| `src/Ravionix.AIGuard.Desktop` | WPF app ([ADR 0001](docs/adr/0001-desktop-ui-wpf.md)) |
| `src/Ravionix.AIGuard.Native` | Read-only process snapshot (the only native code; surface pinned by tests) |
| `src/Ravionix.AIGuard.Fix` | "Fix this": one-value changes to Claude Code settings, with undo. Used by the desktop app only |
| `tests/Ravionix.AIGuard.Core.Tests` | Unit, fixture and architecture tests |
| `docs/design-note.md` | Discovery sources, risk model, masking, threat model |
| `docs/copied-code.md` | Code copied from RavionixGuard, with source commits |
| `THIRD-PARTY-NOTICES.md` | Licences of third-party material (gitleaks rules, MIT) |
| `tools/secret-rules` | Dev-time converter that builds the secret rule pack from gitleaks |

## Run

```
dotnet run --project src/Ravionix.AIGuard.Cli -- scan
dotnet run --project src/Ravionix.AIGuard.Cli -- scan --html > report.html
dotnet run --project src/Ravionix.AIGuard.Cli -- scan --project D:\code\my-repo --json
dotnet run --project src/Ravionix.AIGuard.Cli -- scan --known-projects
```

M2 covers Claude Code in depth plus Claude Desktop, Cursor, VS Code + Copilot, Copilot CLI, Codex,
Gemini CLI, Windsurf/Devin, Cline, Roo Code and Continue. Output goes to the console; nothing is saved
unless you redirect it.

M3 adds the secrets check (plain-text keys, always masked). M4 adds static checks of skills,
plugins, rules and instruction files and locally installed MCP server packages: hidden Unicode,
download-and-run, "paste this first" setup steps, credential paths and tool-poisoning text. Rules
live in `src/Ravionix.AIGuard.Core/AddOns/addon-rules.json`; nothing is run to check it.

M5 adds the fake AI app check: shortcuts, installed programs and Store apps that use an AI brand
name (including lookalikes such as "CIaude") are checked for an offline Authenticode signature from
the right publisher, and shortcuts that launch PowerShell or a script instead of the app are flagged.
Vendor publishers live in `src/Ravionix.AIGuard.Core/FakeApps/ai-vendors.json`.

M6 adds the risk report: findings from every check are merged (the same MCP server or file is reported once,
with every place it was seen), the PC gets one of three ratings (Act now, Check soon, Nothing urgent found) by
a stated rule, and every report ends with what the scan can't see. `--html` prints a self-contained report
that loads and runs nothing.

M6b adds the desktop window (`dotnet run --project src/Ravionix.AIGuard.Desktop`): scan, the rating, each
finding in plain words, Copy path, and Export HTML to a folder you choose (never into a folder the app scans).
The scan itself only reads.

M6d adds "Fix this" in the desktop app for three findings: Claude Code's bypass mode in your own settings, the
setting that skips the bypass-mode warning, and a plugin that runs hooks (turned off where your settings turn it
on). The window shows the exact file, setting and before/after value; nothing changes until you say yes; only that
value's bytes change; and every fix is listed for undo. The undo list keeps values only, never a copy of a file.
A fix is refused if the file changed since the scan, has duplicate keys or comments, is a link, is read-only or is
open in another program. The command-line tool cannot change anything. Details: design note section 22.
F2 adds fixes that insert a line (a plugin that is on by default, a plugin or MCP server a project turns on, the
latter two only in an existing settings.local.json) and an opt-in "Harden settings" button that adds bypass mode off
and deny rules for SSH keys, AWS credentials and .env files to your own settings. Undo removes exactly what was added.
F3 gives every finding numbered "How to fix it by hand" steps, in the window and in the text, JSON and HTML
reports: rotate an exposed key at the provider (key pages as plain text), use Claude Code's own commands for anything
in ~/.claude.json, uninstall a fake app from Settings, and so on. A test fails if any rule the scanner can raise has
no steps.

F6 redesigns the window in a dark look, on WPF's built-in Fluent theme (no new package), with system colours under
High Contrast. Until the first scan there is a start screen with one Scan button. After it there are five tabs:
Overview (the count to check, the rating, four tiles and the top three things to do), Agents, Add-ons, Findings
(filters and search) and History (undo). "Fix N now" shows each one-click fix in its own preview, as a line diff,
and makes nothing without Apply fix. What the scan can't see is one click away from every screen. Details: design
note section 22.

F7 leads the Agents tab with one card per agent, showing how much it can do without asking, from green "Asks first"
to red "Full control", and grey "Can't tell" when its settings can't be read. The level is always written out.
"Make it safer" appears only where a one-click fix lowers the level. "Fix N now" gains Skip this one, and finding
titles are in everyday words. Details: design note section 23.

F8 shows where each agent is installed, read from the files and never by running them: "Installed at
C:\…\claude.exe · v2.1.304". An agent whose program is gone but whose settings are still there gets a grey "Not
installed" card that says where the old settings are, and it isn't counted as an agent on the PC. Details: design
note section 24.

F8.1 makes the Overview tiles buttons that open what they count, puts each agent's install path right under its
name with an "Open folder" link, and rewrites the last technical titles in everyday words. Details: design note
section 25.

F8 step 2 searches every fixed drive for the folders an agent is set up in, and shows each one on the agent's card
with the level the agent really has there: worst first, with copies marked and an "Open folder" link. The card's
colour is the worst of them all, and it names the folder that sets it. Saved reports write the user's folder as
%USERPROFILE%. Details: design note section 26.

F8.2a counts each backup or copy of a project once, under its original. Severity now follows what a folder really
allows, secrets are named and weighed by where they sit, and OneDrive folders that are on the PC are checked
without downloading anything. Details: design note section 27.

F8.3 adds "See all permissions" on every agent card, folder row and copy: one page with the starting mode, every
rule that runs without asking, asks or is blocked, the tool servers, plugins, programs that start on their own and
extra folders, each with the file it comes from. Saved tokens in rules are always hidden. Details: design note
section 28.

F8 step 3 adds OpenClaw (who can message it on WhatsApp and Telegram, whether it can run commands, whether its
gateway is reachable, and whether it starts on its own), LM Studio and JetBrains AI. Other AI tools it doesn't check
yet show up as "found, not checked yet" instead of being invisible. Details: design note section 29.

F9 lets the app remove a risky entry from a project folder's Claude Code settings: a rule that allows every
command, an approved command that holds a token (which can't be undone, and comes with a reminder to change the
token), or a project hook. Every removal is previewed first, and the folder's copies are offered separately.
Details: design note section 31.

F10 adds Watch mode. AI Guard can stay in the notification area and tell you when an agent gets more freedom: a level
going up, a saved token, a rule that allows every command, bypass mode, an OpenClaw channel opened, or an agent
started with a full-control flag. It never changes anything by itself; its buttons open the usual preview. Details:
design note section 32.

F11 protects AI Guard itself. Anything that makes it less watchful (undo a fix, turn Watch off or pause it, quit
while watching, mute an alert) asks for Windows Hello first, or a typed word where Hello is not set up. Its own
records are signed, so a change made outside the app is reported. A heartbeat tells you if Watch was stopped without
you closing it. It detects; it can't stop a program running as you, and the Protection panel says so. Details:
design note section 33.

F12 adds a "Your Windows account" card at the top of the Agents tab: whether you're an administrator, how strict UAC
is, any agent running (or set to run) as administrator, and drive roots or top-level folders any account can change.
It changes nothing. "How to" walks through running agents in a separate standard account, with each command shown to
copy and its undo. Watch mode also tells you when an agent starts as administrator. Details: design note section 34.

F13 looks for keys an AI agent can read outside settings files: shell history, the sign-in files of git, npm, AWS,
Docker, GitHub CLI, kubectl, Wrangler, Vercel, Azure and gcloud, and SSH keys with no passphrase. Each finding says
what kind and how many, never the value, and whether Claude Code's deny rules block it. One click adds the deny
rule; history gets steps instead. AI chat logs are never opened: AI Guard only notes that they exist. Details: design
note section 35.

M6c adds "Open file location", which shows the file in File Explorer (only for a real, local path reached
through no links), and runs the whole test suite a second time with Turkish and US English culture data.

M7a hardens it: every parser is fuzzed, hostile file systems (links, locks, long and odd names, denied folders)
are reported rather than crashing, a whole-scan time and file budget applies, packages are lock-filed and audited,
an unsigned MSIX is built as a dry run (`build/msix/package.ps1`), and `docs/privacy-facts.md` is generated from
the code.

G1 adds VS Code, Cursor and Windsurf extension checks, decodes hidden text before applying the text rules, finds
uvx/pip MCP server code offline, and checks machine-wide Store packages.

## Build

```
dotnet build -c Release
dotnet test -c Release
dotnet format --verify-no-changes
```

Requires the .NET SDK pinned in `global.json`.

## Contributing

Contributions are welcome: new checks, support for more AI agents, fixes and tests. Read
[CONTRIBUTING.md](CONTRIBUTING.md) to get started, and please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Download

Preview builds are on the [Releases](../../releases) page: a portable zip, not code-signed yet. Each release lists
its SHA-256, and you can check that a download was built from this repo by GitHub Actions:

```
gh attestation verify RavionixAIGuard-<version>-win-x64-preview.zip --repo nickjay998/RavionixAIGuard
```

## Name and logo

You're welcome to fork AI Guard and build on it. The RAVIONIX name and logo aren't covered by the license, so if you
share a modified version, please give it a different name, so nobody mistakes it for an official build.

## License

[Apache License 2.0](LICENSE). Third-party material is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
Copyright 2026 Nick J.; see [NOTICE](NOTICE). AI Guard is provided as-is, without warranty; see the license for details.
