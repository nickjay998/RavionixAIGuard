# Ravionix AI Guard — project brief

Owner: nickjay998. Advisor session: "Advisor" (reviews every merge; status board at `E:\AI-PROJECTS-rescue-2026-09-26\Advisor\RavionixAIGuard\STATUS.md`).
Sister product: RavionixGuard (repo code name SentinelGuard, `E:\AI-PROJECTS-rescue-2026-09-26\SentinelGuard`). Same owner, so proven code may be copied in. Copy it, don't reference it across repos, and note the source commit.

**Read first:** the research report `E:\AI-PROJECTS-rescue-2026-09-26\Advisor\reports\Ravionix AI Guard product research.md`. It has the per-agent config paths, detection techniques, licences, reuse table and the M0–M8 milestone plan with attack-fixture acceptance tests. Where this brief and the report differ, ask the advisor.

## What it is
A local-only Windows app that finds the AI agents on a PC, reads what they are allowed to do, judges the risk and explains it in plain English. Later it also watches what they actually do.

Pitch: **"See what your AI agents can do, and what they're doing."**

## Design principles (hard requirements)
1. Never reads AI conversation content or prompts/history. Only config, permissions, add-ons and (later) actions.
2. Never displays or logs a full secret. Mask it (prefix + last 4) and never write the full value anywhere.
3. Never changes a setting without your OK. Every fix shows you the change first and can be undone.
4. Nothing leaves the PC. No telemetry, no cloud calls, no update check in v1.
5. Every finding says where it was found (path + key), why it matters and a suggested fix.
6. Treat everything it reads as untrusted data: config files, skills, instruction files. Parse safely, cap sizes, follow no links, run nothing. It must not execute any MCP server or hook to "test" it.

## Version 1 — "Scanner" (no background service)
Runs as the signed-in user. Run it, get a report.

1. **Discovery**: find installed and running agents. Start with:
   - Claude Code: `%USERPROFILE%\.claude\` (settings.json, settings.local.json, skills, plugins, agents, hooks), `%USERPROFILE%\.claude.json`, plus per-project `.claude\` and `.mcp.json`
   - Claude Desktop: `%APPDATA%\Claude\claude_desktop_config.json`
   - Cursor: `%USERPROFILE%\.cursor\` (mcp.json, settings)
   - VS Code + Copilot / AI extensions: user settings, extensions list, `mcp.json`
   Verify every path against current official docs before coding. Don't trust this list blindly. Add a "projects to scan" picker for per-project configs.
2. **Permission reader** (Claude Code first): allow/deny rules, permission mode (flag modes that skip prompts), additional directories, hooks (command + trigger), MCP servers (command, args, source package, env var *names* only), skills, plugins and sub-agents, instruction files.
3. **Secrets check**: API keys/tokens in plain-text files agents can read (.env, configs, shell profiles). Use known key formats and entropy. Mask everything.
4. **Add-on scanner**: static checks of skills, MCP server packages and hooks for risky patterns (download-and-run, credential paths, encoded payloads, hidden instructions). YARA via the engine copied from RavionixGuard, plus our own rules.
5. **Fake AI app check**: installed programs claiming to be Claude/ChatGPT/Copilot/Cursor without the real publisher's Authenticode signature.
6. **Risk + report**: each finding is High/Medium/OK with a reason. Overall score. Report screen plus HTML export.

## Version 2 — "Monitor" (later, separate approval)
Background service, live agent activity log, risky-action alerts (browser password stores, SSH keys, download-and-execute), and unknown processes calling AI service endpoints.

## Engineering rules
- .NET 10, C#. Desktop UI (pick WPF or WinUI and justify it in a short ADR). Core logic in a library with no UI dependency.
- Test-first for every parser and rule. Fixture configs (sample settings.json, .mcp.json, …) in tests, including malformed and hostile ones.
- Private GitHub repo. CI: build, test, `dotnet format`, vulnerable-package gate, secret scanning. SHA-pinned actions.
- Small branches; merge to main only after full suite passes. Report each merge to the advisor (tests pass/fail/skip, what changed). Owner pushes.
- No telemetry libraries. No network code in v1.

## First task
1. Init repo + solution skeleton (Core library, Desktop app, Tests, CI), CLAUDE.md, .gitignore, README.
2. Write a short design note: discovery sources (with doc links), finding/risk model, masking rules, threat model for hostile config files.
3. Build the **Claude Code permission reader** + tests as the first working piece. Report back to the advisor before starting discovery for other agents.
