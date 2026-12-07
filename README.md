# Ravionix AI Guard

**See what your AI agents can do, and what they're doing.**

AI Guard is a local-only Windows app that finds the AI coding agents and assistants on a PC, reads what each one
is allowed to do, judges the risk and explains it in plain English.

> **Preview.** AI Guard is an open-source project by Nick J. and is under active development. Bug reports are
> welcome in [Issues](../../issues). Official builds are published only on this repo's [Releases](../../releases) page
> and ravionix.com. Preview builds are not code-signed, so Windows SmartScreen may show a warning on first run.

## What it checks

- **AI agents on the PC.** Finds installed agents, where they are installed, and the project folders they are set up
  in, then rates how much each one can do without asking, from "Asks first" to "Full control".
- **Permissions.** Starting modes, allowed and blocked commands, hooks, tool (MCP) servers, plugins and extra folders,
  each with the file it comes from.
- **Exposed secrets.** API keys and tokens in plain-text files an agent can read, such as project files, shell
  history and tool sign-in files. Values are always masked.
- **Add-ons.** Skills, plugins, rules, instruction files, editor extensions and locally installed tool servers are
  checked for hidden text, download-and-run steps, credential paths and tool-poisoning text. Nothing is run.
- **Fake AI apps.** Shortcuts, programs and Store apps that use an AI brand name are checked for a valid signature
  from the real publisher.
- **Your Windows account.** Administrator rights, UAC level and folders that any account can change.

Each finding says where it was found, why it matters and how to fix it. Some can be fixed in one click: the app
shows the exact change first, changes nothing until you approve, and every fix can be undone.

**Watch mode** can stay in the notification area and tell you when an agent gets more freedom. It never changes
anything by itself.

**Supported tools** include Claude Code, Claude Desktop, Cursor, VS Code with Copilot, Copilot CLI, Codex,
Gemini CLI, Windsurf, Cline, Roo Code, Continue, OpenClaw, LM Studio and JetBrains AI. Others are listed as
"found, not checked yet".

## Design principles

1. AI conversation content, prompts and history are not read.
2. Secrets are shown masked: provider, prefix and last four characters only.
3. Settings change only with your approval. Each fix shows the change first and can be undone.
4. Local only: no telemetry, no cloud calls and no update check.
5. Each finding states where it was found, why it matters and what to do.
6. Files are treated as untrusted input: size-capped, parsed safely and never executed.

Principles 4 and 6 are enforced at build time (`BannedSymbols.txt`) and by architecture tests. The full list of
what the app reads and keeps is in [docs/privacy-facts.md](docs/privacy-facts.md).

## Download

Preview builds are published on the [Releases](../../releases) page as a portable zip (not code-signed). Unzip it
and run `Ravionix.AIGuard.Desktop.exe`, or `cli\aiguard.exe scan` from a terminal. Each release lists its SHA-256,
and its build provenance can be verified with:

```
gh attestation verify RavionixAIGuard-<version>-win-x64-preview.zip --repo nickjay998/RavionixAIGuard
```

## Command line

```
aiguard scan
aiguard scan --html > report.html
aiguard scan --project D:\code\my-repo --json
aiguard scan --known-projects
```

Output goes to the console; nothing is saved unless you redirect it. The command-line tool never changes anything.

## Build

```
dotnet build -c Release
dotnet test -c Release
dotnet format --verify-no-changes
```

Requires Windows and the .NET SDK pinned in `global.json`.

| Path | What |
|---|---|
| `src/Ravionix.AIGuard.Core` | Discovery, parsers, rules and scoring. No UI dependency. |
| `src/Ravionix.AIGuard.Cli` | `aiguard` command-line tool |
| `src/Ravionix.AIGuard.Desktop` | Desktop app (WPF, [ADR 0001](docs/adr/0001-desktop-ui-wpf.md)) |
| `src/Ravionix.AIGuard.Fix` | One-click fixes with undo, used by the desktop app only |
| `src/Ravionix.AIGuard.Native` | Read-only process snapshot, the only native code |
| `tests/` | Unit, fixture, fuzz and architecture tests |
| `docs/design-note.md` | Discovery sources, risk model, masking and threat model |

## Security

Report vulnerabilities privately to **security@ravionix.com**, not in a public issue. See
[SECURITY.md](SECURITY.md) for what to include and what is out of scope.

## Contributing

Contributions are welcome, including new checks, support for more AI agents, fixes and tests. See
[CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

## Name and logo

The license allows forks and modified versions. It does not cover the RAVIONIX name or logo, so modified versions
must be distributed under a different name.

## License

[Apache License 2.0](LICENSE). Third-party material is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
Copyright 2026 Nick J.; see [NOTICE](NOTICE). AI Guard is provided as-is, without warranty; see the license for details.
