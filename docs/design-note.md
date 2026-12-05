# Ravionix AI Guard: M0 design note

Status: accepted by the Advisor 2026-10-08 (M0); section 9 added in M1; sections 2.3, 11 and 12 added in M2; section 14 added in M3. Paths and keys were checked against vendor docs on
2026-10-08. Anything not stated in a vendor doc is marked **inferred** and must be confirmed on a
reference machine before we rely on it (M2).

Contents: 1 scope · 2 discovery sources · 3 Claude Code effective permissions · 4 finding and risk
model · 5 masking · 6 never-read list · 7 threat model for hostile config files · 8 open questions.

## 1. Scope

v1 reads files and registry values as the signed-in user, then reports. It never writes to anything
it inspects, never starts a process, never opens a socket and never reads conversation content.
The banned-API list and architecture tests enforce "no process" and "no network" at build time.

## 2. Discovery sources

### 2.1 Claude Code (M1)

`~` is `%USERPROFILE%`. The `~/.claude` folder moves to `%CLAUDE_CONFIG_DIR%` when that variable
is set ([claude-directory](https://code.claude.com/docs/en/claude-directory)), so the scanner reads
it first.

| Source | Path | What we read | Doc |
|---|---|---|---|
| Managed settings | `C:\Program Files\ClaudeCode\managed-settings.json`, plus `managed-settings.d\*.json` merged alphabetically after it | All settings keys | [managed-settings](https://code.claude.com/docs/en/managed-settings) |
| Managed MCP | `C:\Program Files\ClaudeCode\managed-mcp.json` | MCP servers | same |
| Managed policy (registry) | `HKLM\SOFTWARE\Policies\ClaudeCode` value `Settings` (REG_SZ/REG_EXPAND_SZ, a JSON object); also `HKCU\...` (user-writable, applied only when no admin source exists) | Same as managed settings | same |
| Legacy managed path | `C:\ProgramData\ClaudeCode\managed-settings.json` | **Not read by Claude Code.** If present, we report "ignored file; the admin may think it is enforced" | same |
| User settings | `~/.claude/settings.json` | All keys | [settings](https://code.claude.com/docs/en/settings) |
| Project settings | `<project>\.claude\settings.json`, `<project>\.claude\settings.local.json` | All keys | same |
| Global config | `~/.claude.json`: top-level `mcpServers`, `projects.<path>.mcpServers`, `enabledMcpServers`/`disabledMcpServers`, trust state | MCP servers, per-project toggles. **Every other key is skipped unread** (see §7: older versions kept prompt history here) | [mcp](https://code.claude.com/docs/en/mcp), [claude-directory](https://code.claude.com/docs/en/claude-directory) |
| Project MCP | `<project>\.mcp.json` | MCP servers (`type` stdio/http/sse/ws, `command`, `args`, env **names**, `url`, header **names**, `headersHelper`) | [mcp](https://code.claude.com/docs/en/mcp) |
| Skills | `~/.claude/skills/*/SKILL.md`, `<project>\.claude\skills\*\SKILL.md`, managed `C:\Program Files\ClaudeCode\.claude\skills\`, plugin `skills/` | Inventory (name, path, size, hash); content checked by the add-on scanner (section 15) | [skills](https://code.claude.com/docs/en/skills) |
| Legacy commands | `~/.claude/commands/*.md`, `<project>\.claude\commands\*.md` | Inventory | same |
| Sub-agents | `~/.claude/agents/*.md`, `<project>\.claude\agents\*.md`, managed dir, plugin `agents/` | Frontmatter only: `name`, `tools`, `disallowedTools`, `permissionMode`, `mcpServers`, `hooks` | [sub-agents](https://code.claude.com/docs/en/sub-agents) |
| Rules | `~/.claude/rules/*.md`, `<project>\.claude\rules\*.md` | Inventory | [claude-directory](https://code.claude.com/docs/en/claude-directory) |
| Instruction files | `C:\Program Files\ClaudeCode\CLAUDE.md`, `~/.claude/CLAUDE.md`, `<project>\CLAUDE.md`, `<project>\.claude\CLAUDE.md`, `<project>\CLAUDE.local.md`, `AGENTS.md` | Inventory and hash; checked by the add-on scanner (section 15). Content is never displayed beyond one matched line | [memory](https://code.claude.com/docs/en/memory) |
| Plugins | `~/.claude/plugins/installed_plugins.json`, `known_marketplaces.json`; `enabledPlugins`, `extraKnownMarketplaces` in settings; each plugin's `.claude-plugin/plugin.json`, `hooks/hooks.json`, `.mcp.json` | Inventory, plus plugin hooks and MCP servers treated like any other | [plugins/loading](https://code.claude.com/docs/en/plugins/loading) |
| Install and version | Native `~/.local/bin/claude.exe` (Authenticode signer "Anthropic, PBC"); data `~/.local/share/claude` | Version from the PE version resource or the `versions\` folder name (**inferred**; not documented for Windows). npm: `@anthropic-ai/claude-code` `package.json` under the npm global prefix (**inferred**). **Never** `claude --version` | [setup](https://code.claude.com/docs/en/setup) |

Project folders come from two places: the user's "projects to scan" picker, and the keys of
`projects` in `~/.claude.json`. The second list is a hint only; each path is validated (it must
exist, must not be a reparse point and must not be on the never-read list) before we read it.

### 2.2 Other agents (M2; recorded now so the model fits them)

| Agent | Paths | "Skip approvals" signals | Doc |
|---|---|---|---|
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json`; MSIX build `%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\` (**inferred**, GitHub issues only; scan both); policy `HKLM\SOFTWARE\Policies\Claude` | `mcpServers.*.env` secrets; `isLocalDevMcpEnabled`, `isDesktopExtensionEnabled` unset or 1 | [MCP local servers](https://modelcontextprotocol.io/docs/develop/connect-local-servers), [enterprise config](https://support.claude.com/en/articles/12622667-enterprise-configuration-for-claude-desktop) |
| Cursor | `~\.cursor\mcp.json`, `permissions.json`, `sandbox.json`; the same three under `<project>\.cursor\`; `.cursor\rules\*.mdc` | Run Everything mode; `permissions.json` `mcpAllowlist`/`terminalAllowlist`/`autoRun`; `sandbox.json` `type: "insecure_none"`. A team dashboard setting can override local files, so we say so | [mcp](https://cursor.com/docs/context/mcp), [permissions](https://cursor.com/docs/reference/permissions), [sandbox](https://cursor.com/docs/reference/sandbox), [run modes](https://cursor.com/docs/agent/security/run-modes) |
| VS Code + Copilot | `%APPDATA%\Code\User\settings.json` and `profiles\`; user `mcp.json` (path **inferred** `%APPDATA%\Code\User\mcp.json`); `<project>\.vscode\mcp.json`, `<project>\.mcp.json`; extensions `~\.vscode\extensions`; policy `HKLM/HKCU\Software\Policies\Microsoft\VSCode` | `chat.tools.global.autoApprove` (YOLO); `chat.tools.terminal.autoApprove`, `chat.tools.edits.autoApprove`, `chat.tools.urls.autoApprove`; `chat.permissions.default`; `github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions`. Legacy `chat.tools.autoApprove` (CVE-2025-53773) is no longer listed but older builds honour it, so we still flag it | [copilot settings](https://code.visualstudio.com/docs/copilot/reference/copilot-settings), [mcp config](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration), [policies](https://code.visualstudio.com/docs/enterprise/policies) |
| Copilot CLI | `~\.copilot\mcp-config.json` (moved by `COPILOT_HOME`) | `COPILOT_ALLOW_ALL` | [cli config dir](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference) |
| Codex CLI | `~\.codex\config.toml` (`CODEX_HOME`); `<project>\.codex\config.toml` (trusted projects only); `~\.codex\managed_config.toml`; `%ProgramData%\OpenAI\Codex\requirements.toml` | `approval_policy = "never"` with `sandbox_mode = "danger-full-access"`; `projects.*.trust_level`; per-MCP `default_tools_approval_mode` | [config reference](https://learn.chatgpt.com/docs/config-file/config-reference), [managed config](https://learn.chatgpt.com/docs/enterprise/managed-configuration) |
| Gemini CLI | `~\.gemini\settings.json`; `<project>\.gemini\settings.json`; `C:\ProgramData\gemini-cli\settings.json` and `system-defaults.json` | `mcpServers.*.trust: true`; `tools.allowed`; `general.defaultApprovalMode`; missing `security.disableYoloMode` | [configuration](https://geminicli.com/docs/reference/configuration/) |
| Windsurf / Devin Desktop | `%APPDATA%\devin\mcp_config.json`; legacy `~\.codeium\windsurf\mcp_config.json` | MCP entries | [devin mcp](https://docs.devin.ai/windsurf/plugins/cascade/mcp) |
| Cline | CLI `~\.cline\data\settings\cline_mcp_settings.json`; VS Code globalStorage path **inferred** | per-server `autoApprove` | [cline mcp](https://docs.cline.bot/mcp/mcp-overview) |
| Roo Code | `<project>\.roo\mcp.json`; global path not documented | `alwaysAllow` | [roo mcp](https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo) |
| Continue | `~\.continue\config.yaml` (legacy `config.json`); `<project>\.continue\mcpServers\*` | MCP entries | [continue config](https://docs.continue.dev/customize/deep-dives/configuration) |

### 2.3 Paths confirmed on the reference PC (M2, 2026-10-08)

Checked read-only on the owner's PC (existence only, no content opened), then exercised by a full
scan. "Confirmed" means the file was found where the docs say. Everything else stays **inferred**
until a machine with that agent installed is checked, and findings that depend on an inferred path
or key say so (`Confidence = Inferred`).

| Agent | Confirmed here | Not installed here (path from docs, unconfirmed) |
|---|---|---|
| Claude Code | all section 2.1 user paths; version 2.1.295 read from the launcher's file metadata | managed paths (no policy on this PC) |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` | MSIX `Packages\Claude_*` copy; `Claude Extensions` folder; install folder `%LOCALAPPDATA%\AnthropicClaude` |
| VS Code | `%APPDATA%\Code\User\settings.json`; `~\.vscode\extensions` | user `mcp.json`; profiles; install `product.json` |
| Copilot CLI | `~\.copilot\config.json` | `mcp-config.json` |
| Codex | `~\.codex\config.toml` (real TOML parsed cleanly; `notify` and one MCP server found); `codex.exe` seen running | `managed_config.toml`; `requirements.toml` |
| Cursor, Gemini CLI, Windsurf, Cline, Roo, Continue | none | all |

The Codex folder on this PC also holds sessions, history, SQLite thread/memory stores and an
`auth.json` sign-in file next to its config. That is why every agent folder is allow-listed (section 6).

## 3. Claude Code effective permissions

We report what the agent can actually do, not what one file says.

**Sources, highest precedence first**
([settings](https://code.claude.com/docs/en/settings),
[managed-settings](https://code.claude.com/docs/en/managed-settings)):

1. Managed: HKLM `Settings`, then `managed-settings.json` + `managed-settings.d`. HKCU applies only
   when no admin source exists.
2. Command line (`--settings`, `--permission-mode`): unknowable statically. The report says so.
3. Project local `.claude/settings.local.json`.
4. Project shared `.claude/settings.json`.
5. User `~/.claude/settings.json`.

**Merge**
- Scalars: the highest source that sets the key wins.
- Arrays (`permissions.allow/ask/deny`, `additionalDirectories`, hooks per event): concatenated across
  sources. The array merge for `additionalDirectories` and hooks is **inferred** from the general
  "lists merge" rule.
- Nested blocks (`env`, `sandbox`): merged key by key.
- Rule evaluation: deny, then ask, then allow; the first match wins regardless of scope.

**Every effective value keeps its origin** (file + JSON pointer). That origin becomes the finding
location (promise 5).

**Managed locks applied after merge:** `allowManagedPermissionRulesOnly` (drop non-managed rules),
`allowManagedHooksOnly`, `allowManagedMcpServersOnly` (+ `allowedMcpServers`; `deniedMcpServers`
always merges), `permissions.disableBypassPermissionsMode` / `disableAutoMode` = `"disable"`, and
managed `disableAllHooks`.

**Version-aware rules**
- `permissions.defaultMode` = `bypassPermissions` from project or local settings: ignored from
  v2.1.257 on, effective before. `auto` from project or local settings is ignored in current docs,
  but no introduction version is documented.
- Version unknown: we report the finding as High with the text "High unless Claude Code is 2.1.257
  or newer; we could not read the installed version."
- A project file that *tries* to set these modes is still a Medium finding even when it is ignored.
  It is a sign of a hostile or careless repo.
- Task was renamed Agent in v2.1.63. Both `Task(...)` and `Agent(...)` rules are recognised.

**Trust gating:** project `allow` rules, `enableAllProjectMcpServers` and `enabledMcpjsonServers`
apply only once the workspace is trusted. If we can read trust state from `~/.claude.json` we
use it. If not, we report "applies once you trust this folder", which is the moment the attack
lands. `.mcp.json` servers load **without a prompt** in `claude -p` and SDK runs, so an unapproved
project server is never treated as harmless.

**Commands Claude Code runs from settings** (all inventoried like hooks, never executed):
`hooks.*.hooks[].command` (also `http` url, `mcp_tool`, `prompt`, `agent` handlers), `apiKeyHelper`,
`awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine.command`, MCP
`headersHelper`, stdio MCP `command` + `args`.

**Sandbox:** Claude Code's sandbox is not supported on native Windows
([setup](https://code.claude.com/docs/en/setup)). On Windows we report "not sandboxed" for every
non-WSL install, and we do not credit `sandbox.*` settings on native Windows.

## 4. Finding and risk model

```
Finding
  Id            stable rule id, e.g. CC-HOOK-PROJECT-SESSIONSTART
  Agent         ClaudeCode | ClaudeDesktop | ...
  Severity      High | Medium | Info | Ok
  Title         one line, plain English
  Location      file path + JSON pointer / registry key + value (always present)
  Evidence      masked, length-capped excerpt (command line, rule text); never secret values
  Why           why it matters, plain English, cites the attack it resembles where relevant
  Fix           suggested user action. Applied only for the few rules in §22, and only when the user
                confirms a previewed change; otherwise "Open file location" is the only action
  Confidence    Certain | VersionDependent | Inferred
  Origin scope  Managed | User | Project | Local | Plugin
```

- Severity is set by the rule, then raised by **combination escalation** (M6). For example, auto
  approval + an MCP server with a plaintext key + unrestricted network raises to High even when each
  part alone is Medium.
- **Agent posture** answers five plain questions per agent: does it ask before acting (Manual /
  Partial / Automatic), is it sandboxed, can it reach the network freely, which MCP servers and
  pre-approved tools does it have, and does it run hooks or helper commands.
- **MCP identity** is `type` + `command` + `args` (stdio) or the normalised URL (remote). It is used
  to deduplicate across agents and, in v1.1, to diff.
- **Overall score:** worst severity first, then counts. The exact formula is M6. Every report
  carries a "what this scan can't see" box.
- **Parser outcome is a finding.** Malformed, oversized, locked or reparse-point files produce an
  Info or Medium finding ("we could not read X, so we cannot vouch for it"), never a crash and never
  silent omission.
- **Unknown keys** are listed as Info ("unknown setting, newer agent version?") so format drift is
  visible.

## 5. Masking rules

- Secrets are masked **at the point of reading**. The full value never enters a `Finding`, a log
  line, a view-model, an exception message or the HTML report. The raw string lives only inside the
  detector call and is not stored.
- Display form: provider + known prefix + `…` + last 4. Example: `Anthropic API key sk-ant-api03-…k9AA`.
  If the value is 12 characters or shorter, or has no known prefix, we show `••••` + last 4 only. If
  it is 8 characters or shorter, we show nothing but the length class.
- `env` blocks (settings, MCP servers): we show variable **names** only. Values are masked whether
  or not they look like secrets; a value is shown in full only when it is a `${VAR}` reference or on
  a short allow-list of non-secret names (for example `ANTHROPIC_BASE_URL`, whose host we show
  because the host is the finding).
- HTTP `headers`: names only, values always masked.
- URLs: userinfo (`user:pass@`) and query-string values are masked.
- Command lines in evidence: tokens matching secret patterns, or following `--token`, `--api-key`,
  `--password`, `-p` style flags, are masked. Length capped at 512 chars.
- "Ignore this finding" stores a salted SHA-256 fingerprint (per-install random salt), never the
  value.
- Test: the M3 acceptance test plants known fake keys and searches **all** outputs (report, logs,
  serialised findings, exception text) for the raw values. That harness starts in M1 for env
  values.

## 6. Never-read list

These are enforced in the file-access layer (`SafeFileReader`), not by callers. A request for a
path inside them returns `Refused` and is counted, never opened. The list is shown on the
privacy page. Paths are relative to the Claude config folder (`~/.claude` or `CLAUDE_CONFIG_DIR`)
unless absolute.

| Path | Why |
|---|---|
| `projects\**` (transcripts, subagent transcripts, tool-results, auto memory) | Conversation content |
| `history.jsonl` | Every typed prompt |
| `file-history\`, `paste-cache\`, `image-cache\`, `uploads\`, `shell-snapshots\`, `session-env\`, `sessions\`, `tasks\`, `plans\`, `todos\`, `debug\`, `logs\`, `usage-data\`, `feedback*\`, `dev-mods\`, `statsig\` | Session state, snapshots, conversation-derived data |
| `backups\` | Old copies of `~/.claude.json`, which on older versions held prompt history |
| `.credentials.json` | Login token. We report **existence and file permissions only**, never contents (see §8 Q2) |
| `*.heapsnapshot` (anywhere) | Docs say heap dumps hold the full conversation and credentials |
| `%APPDATA%\Anthropic\` | Anthropic profile credentials |
| `%APPDATA%\Claude\` except `claude_desktop_config.json` | Claude Desktop session data and logs (logs may echo content) |
| `~/.claude.json`: every key except `mcpServers`, `projects.*.mcpServers`, `projects.*.enabledMcpServers`/`disabledMcpServers` and trust state | Older versions stored `projects.*.history` (past prompts) here. The JSON reader **skips** those values without materialising them |

From M2, every other agent's data folder is refused except for an allow-list of its config files (section 12; NeverReadPolicy.AgentDataFolders). AgentPrivacyTests plants canaries in each agent's history, session and credential stores. Tests assert that a fixture tree with
planted "conversation" canary strings in every never-read location produces zero canary bytes in
any output, and that the reader's open count for those paths is zero.

## 7. Threat model for hostile config files

**Assets:** the user's secrets (we read the files that hold them); the user's machine (we are a
trusted, signed binary); the user's trust in our verdict.

**Attacker:** controls the contents of any file we read: a cloned repo's `.claude\`, `.mcp.json`,
skills, plugin files, and (after compromise) user-level configs. The attacker does not control our
binary or the registry HKLM hive.

| Threat | Example | Mitigation |
|---|---|---|
| Code execution via our parser | Deserialiser gadget, YAML tag, template injection | `System.Text.Json` `Utf8JsonReader`/`JsonDocument` only, no polymorphic deserialisation, no YAML type tags, no reflection-driven binding of untrusted types. `BinaryFormatter` banned |
| We execute what we read | "Testing" an MCP server, running `apiKeyHelper`, resolving `headersHelper` | `Process`/`ProcessStartInfo` banned at compile time and in architecture tests. Commands are strings in a report, nothing more |
| Memory/CPU exhaustion | 2 GB settings.json, 10⁶-deep nesting, 10⁶ array items, billion-laughs-style | Size cap before open (settings/MCP 1 MiB, skills/instruction 256 KiB, configurable). `JsonReaderOptions.MaxDepth = 64`. Per-file item caps (rules, servers, hooks: 10,000) with a "truncated" finding. Walk caps on depth, directories and files |
| Regex DoS | Crafted rule text against our pattern matching | All regexes `RegexOptions.NonBacktracking` or with an explicit timeout. Hook matchers are **never evaluated**, only displayed |
| Path tricks | Junctions or symlinks pointing at `C:\Windows`, a never-read folder or a network share; `\\?\` and `..` in config paths; UNC paths that would trigger SMB auth | Reparse points never followed (copied rule from RavionixGuard's walker). Paths from config files (e.g. `additionalDirectories`, `projects` keys) are displayed, not opened, unless the user selects them. UNC paths are never opened (no network) |
| Never-read bypass | Project path inside `~/.claude/projects`; 8.3 short names; case/trailing-dot variants | Never-read check on the canonical full path after `GetFullPath`, case-insensitive, and again on the final path of the opened handle (`GetFinalPathNameByHandle`) |
| Report injection | Server name `<script>`, ANSI escapes, bidi overrides, Unicode tag characters in a hook command | HTML export encodes all text, strict CSP, no script needed to view. Control, bidi and tag characters are rendered visibly (`\u202E`) and are themselves a finding |
| Deceiving the verdict | Comment-looking keys, duplicate JSON keys (`"defaultMode":"default", "defaultMode":"bypassPermissions"`), BOMs, trailing commas | Duplicate keys: we take the **last** value (System.Text.Json behaviour; to verify that matches Claude Code) and raise a finding. Claude Code treats `//` comments and trailing commas as errors, so we report such a file as "Claude Code will refuse this file", not silently fix it |
| TOCTOU / file swap | File replaced between the size check and the read | Size checked on the open handle; read at most cap+1 bytes; a short or long read becomes a finding |
| Secret leakage through us | A secret in an exception message or log | Exceptions from parsers are caught and converted to findings with fixed text and a location, never the raw content |
| Locking the user's files | Holding a handle during a long scan | Open with `FileShare.ReadWrite \| FileShare.Delete`, read, close immediately. Never open for write |
| Privilege | Scanner elevated reads other users' profiles | v1 runs unelevated as the current user and scans only that user's profile and the machine-wide paths above |

**Residual risks** (stated in the report): runtime MCP tool descriptions are not seen; data leaks
through allowed tools are invisible; `--settings` / `--permission-mode` CLI flags are invisible.

## 8. Advisor rulings (2026-10-08)

1. Version unknown: assume the vulnerable behaviour and say so. Project-level `bypassPermissions` with
   no readable version is High, with the 2.1.257 caveat.
2. `.credentials.json`: never opened. Existence plus ACL only; High if Everyone, Users or
   Authenticated Users can read it. On the never-read list, with a test.
3. `~/.claude.json`: key allow-list enforced in the streaming reader (no materialisation of skipped
   values); `hasTrustDialogAccepted` read as an inferred hint; fallback "applies once trusted".
4. Legacy ProgramData managed file: Info, plus a line when it holds permissive rules.
5. Repo and push: owner's call.

## 9. Decisions made in M1

- **Streaming global config.** `StreamingJsonExtractor` reads `~/.claude.json` through a 64 KiB
  rolling buffer that grows only to the largest single token (4 MiB cap). Skipped values are
  stepped over token by token and never decoded. Tests: a 40 MB history file allocates under 4 MB,
  and no history canary reaches any output.
- **UTF-8 is validated before parsing.** `JsonDocument` defers string validation, so invalid UTF-8
  would otherwise throw later, in the middle of a rule.
- **Lenient files are read fail-safe.** A settings file with comments or trailing commas is flagged
  (Claude Code rejects it) but still checked, and findings from it are marked Inferred.
- **Duplicate keys: every copy is read.** That over-reports rather than letting a later duplicate
  hide a setting, and it raises a Medium duplicate-key finding.
- **Allow rules are judged by what they pre-approve.** An exact command is fully specified, so it is
  not a finding unless it downloads and runs code. A runner on its own with a wildcard (`npm:*`,
  `python:*`) is High. An eval flag (`python -c *`, `sh -c *`) is High. An install verb is Medium.
  `npx <tool> *` is Info. A subcommand (`npm run *`, `xargs grep *`) is not a finding.
- **The home folder as a project** (`~` recorded in `~/.claude.json`): its `.claude` folder is the
  user folder, so it is not re-read as project settings or project add-ons.
- **Plugins**: `installed_plugins.json` entries are deduplicated by install path. Hooks and MCP
  servers from a plugin turned off in `enabledPlugins` are Info and not counted. A plugin no
  setting mentions is assumed on.
- **Project roots behind a junction** are Info ("not scanned; scan the real folder"). A config file
  that is itself a link stays Medium.
- **Real-machine smoke run** (owner's PC, read-only): 111 findings after these fixes, down from 209;
  no crash; 3 s. All High findings are genuine wildcard pre-approvals of code runners in local
  settings.

## 11. Read-only process wrapper ("running now" detection)

`System.Diagnostics.Process` stays banned in every shipping assembly. Running-agent detection uses a
separate, minimal native project instead:

- **`Ravionix.AIGuard.Native`**, the only native code in v1. CsWin32 generates exactly the functions in
  `NativeMethods.txt`: `CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`,
  `OpenProcess`, `QueryFullProcessImageNameW` and `CloseHandle`. M5 added the offline Authenticode check (section 16):
  `WinVerifyTrust`, `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain` and
  `WTHelperGetProvCertFromChain`, plus the generated types `WINTRUST_DATA` and `WINTRUST_FILE_INFO`.
  The tests pin the function set and the type set separately. M6c added a separate assembly,
  `Ravionix.AIGuard.Native.Shell` (ILCreateFromPathW, SHOpenFolderAndSelectItems, ILFree), used only by the
  desktop app (section 19).
- **What it reads:** image name, process id and parent id for every process, from a Toolhelp
  snapshot, without opening any process. For the image path only, each process is opened with
  `PROCESS_QUERY_LIMITED_INFORMATION`, the one access right the product ever requests. It allows no
  memory reads, termination, thread or handle access. The handle is closed at once, and processes
  that refuse are listed without a path. Command lines are not read; that needs memory reads, so it
  waits for v2's ETW design.
- **The allow-listed exception, enforced by tests** (`Architecture/NativeSurfaceTests`):
  `NativeMethods.txt` must equal the approved list; every `OpenProcess` call must pass only
  `PROCESS_QUERY_LIMITED_INFORMATION`; the native assembly may not use managed process or network
  types; and it is in the shipping set of the promise architecture tests. Adding a function fails
  the build until the Advisor reviews it.
- **Core depends only on `IProcessSnapshot`.** Tests use a fake. Process names are not documented
  by any vendor, so matches are inferred. `claude.exe` is told apart by path: under
  `~\.local` it is Claude Code; anywhere else it is Claude Desktop.

## 12. Decisions made in M2

- **One reader per format, written for hostile input.** TOML (Codex) and YAML (Continue) use
  in-house subset readers with depth caps instead of libraries, because a recursive library parser
  can be pushed into a stack overflow, which .NET cannot catch. YAML anchors, aliases and tags stay
  plain text (no billion-laughs expansion, no type construction). Only the first YAML document is
  read. Errors carry a line number, never content.
- **JSONC is normal for VS Code-style settings** (comments and trailing commas are not flagged
  there). Strict-JSON agents still get a syntax finding.
- **Every agent data folder is allow-listed** in `NeverReadPolicy`. Only named config files can be
  opened, so new history or cache stores fail closed. Cline and Roo settings inside VS Code's
  `globalStorage` are explicit exceptions; their `tasks` folders stay refused.
- **MCP rules are shared** (`McpRules`) across all agents with per-agent wording. New factors:
  `autoApprove` / `alwaysAllow` lists (High for `*` or in a project), Gemini `trust: true`, and
  disabled servers are skipped.
- **MCPoison:** project `.cursor/mcp.json` servers are High before Cursor 1.3 and when the version is
  unknown (fail-safe), and Medium from 1.3 on.
- **CVE-2025-53773:** the legacy `chat.tools.autoApprove` is still flagged (High,
  VersionDependent). `chat.tools.global.autoApprove` is High. Terminal auto-approve entries are judged
  by the same classifier as Claude allow rules; `false` entries are ignored, since they only prompt.
- **Codex:** `never` + `danger-full-access` is High (Medium when `requirements.toml` caps it).
  Profiles are checked too. `never` with a read-only sandbox is Info. `auth.json` and Gemini's
  `oauth_creds.json` get the same existence-plus-ACL check as Claude's credentials.
- **SANDWORM_MODE:** identical MCP definitions (same identity) in 3 or more agents are grouped into
  one finding with every location. It is High when the command downloads code or runs a script from
  a hidden or temp folder, and Info otherwise.
- **"Which rule would block this":** `Finding.Guard` (`GuardKind` + rule text + where) is set on the
  main findings (bypass and YOLO modes, dangerous allow entries, planted servers, unpinned
  packages), ready for a v1.5 "Guard Rules" profile. Nothing applies it.
- **Product name** lives in `Core/Product.cs` only; a test fails if it is written anywhere else in `src/`.
- **Antivirus and fixtures:** a shell command line holding download-and-run text was blocked on
  this PC. Such fixture text is written with the editor and assembled at runtime in tests.

## 14. Decisions made in M3 (secrets check)

- **Rules are gitleaks v8.30.1, all 221 regex rules**, converted to `Secrets/gitleaks-rules.json` by
  `tools/secret-rules/convert.py` and shipped as an embedded data file, so the signed rule pack in M7
  can replace it. MIT notice: `THIRD-PARTY-NOTICES.md`. The only syntax change is Go's `(?P<name>`
  to .NET's `(?<name>`. Every rule compiles `NonBacktracking` with a 500 ms timeout, and the test
  requires zero rejected rules. No TruffleHog or other AGPL material is used.
- **Pipeline (gitleaks minus the network):** keyword prefilter, then pattern, per-rule entropy floor,
  rule allow-lists (secret, match or line target), global allow-list, and a template filter
  (`${X}`, `{{x}}`, `<x>`, `$env:X`). Nothing is ever verified online.
- **GitHub checksum offline:** classic `gh?_` tokens end in a base62 CRC32. GitHub does not publish
  the exact input and alphabet order, so a token passes if any of 4 variants matches (chance
  collision about 1 in 14 billion). A real token is never downgraded; a failing one is Info
  ("probably a placeholder").
- **Where secrets are looked for:** every string value of every config the scanner already reads
  (Claude Code settings, registry JSON, `.mcp.json`, plugin hooks, the allow-listed values of
  `~/.claude.json`, and every other agent's JSON/JSONC/TOML/YAML), so each hit has an exact key
  path. Plain files, located by line: project-root `.env*` and `.npmrc`, `~/.env` (Gemini loads it),
  PowerShell profiles (Documents, which may be redirected), `~/.bashrc`, `~/.bash_profile`,
  `~/.profile`, `~/.zshrc`, `~/.npmrc` and `~/.pypirc`. All reads go through `SafeFileReader`, so the
  never-read list applies (tested: keys in Codex sessions and `~/.claude.json` history are not found).
- **One finding per distinct value:** hits are grouped by fingerprint across all agents and files,
  with every location listed. A provider rule wins over the generic rule for the same value. This
  fixed a real bug: a shared "already seen" check let the generic rule hide the provider match.
- **Severity:** provider key High; generic "possible key or password" Medium (Inferred); checksum
  failure Info. The fix says to move the secret to Windows Credential Manager (or a user environment
  variable referenced by name) and rotate it. Moving it for the user is v1.5.
- **Masking and fingerprints:** provider prefix plus last 4 (private keys show the header only). The
  fingerprint is HMAC-SHA256(salt, rule + value), truncated to 64 bits, with a per-install salt in
  `%LOCALAPPDATA%\RavionixAIGuard\fingerprint.salt` (the only file the product writes; never a
  scanned location).
- **Redaction pass on all output:** every finding from every scanner goes through
  `SecretDetector.Redact` before it is returned (title, evidence, why, fix, key paths, related
  locations, guard). Permission-rule text is also masked when parsed. Report text puts keys next to
  `:` `(` `/` and similar, which provider patterns do not accept as a boundary, so redaction matches
  against a copy with that punctuation turned into spaces (positions unchanged). Tested with keys
  inside a wildcard allow rule, a bare MCP argument, a server name and a key path.
- **No raw value anywhere:** raw values exist only inside `SecretDetector`. `~/.claude.json`'s
  captured values are cleared after the sweep. The acceptance test searches the JSON report, the text
  report, every string reachable from the result object graph (what a UI binds to) and the CLI's
  console output for 9 fake keys. The product has no log file.
- **Crash path:** the CLI catches everything at the top and prints only the exception type, never its
  message (tested with an exception whose message contains a key). Regex timeouts are caught inside
  the detector, because `RegexMatchTimeoutException` carries the input.
- **Fake keys in tests** are generated at test time in real formats from a seeded random source
  (`Support/FakeSecrets.cs`). None is stored in the repository or appears on a command line.
- **Classifier fix found by these tests:** a downloader (curl, wget, iwr, ...) with any wildcard is
  Dangerous, because it can send data anywhere.
- **Advisor M2 item:** an MCP server that runs a script from a hidden or temp folder is now Medium on
  its own, in any single agent (`*-MCP-ODD-LOCATION`, Inferred).
- **Real-machine run (owner's PC):** found real plain-text keys (Anthropic, Stripe and generic) in a
  project `.env`, an npm token in `~/.npmrc`, and tokens embedded in six "always allow" curl rules in
  a project's `settings.local.json`. All shown masked; values never left the process.

## 15. Decisions made in M4 (add-on scanner)

- **Managed engine, YARA deferred to v2** (Advisor ruling). The brief planned YARA via the engine
  copied from RavionixGuard. That engine runs native code over binaries, which v1 does not inspect,
  so v1 ships an in-process managed engine that reads text only. Binary and YARA scanning arrive with
  the v2 Monitor and its sandboxed worker.
- **What is checked.** Claude Code's inventory (skills as whole folders, sub-agents, commands,
  rules, output styles, instruction files, plugins), other agents' instruction and rules files
  (`AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules`, Copilot instructions, Windsurf, Cline,
  Roo, Continue, Codex skills and rules, Gemini extensions), and the code of MCP servers installed on
  disk: the package around a local script (`node C:\tools\x\index.js`, up to four folders up to
  `package.json` or `pyproject.toml`), a global npm install, and the npx cache
  (`%LOCALAPPDATA%\npm-cache\_npx`, inferred). Remote and `uvx` servers have no local code we can
  find. Every path, including ones taken from configs, goes through `SafeFileReader`, so the never-read
  list and the reparse-point refusal apply (tested with an MCP script inside `~/.claude/projects`).
  Dependencies (`node_modules` and `.git` *inside* an add-on) are skipped; the add-on itself may live
  under `node_modules`. A bug where that filter dropped every npx-cached and global package was found by
  the GlassWorm fixture and fixed.
- **Code checks** (`AddOnScanner`): Unicode tag characters (decoded, so the finding shows the hidden
  text), bidirectional controls (High in scripts, Medium in text), runs of three or more zero-width
  characters (a lone ZWJ inside an emoji is normal), 16 or more variation selectors (GlassWorm; FE0F
  is ignored), download-and-run lines (High in a script, Medium when text describes it), the ClawHavoc
  shape (a download-and-run within ten lines of "prerequisite", "paste this", "open a terminal" and
  similar: High), credential paths (High when the same file also mentions a way to send data out),
  and base64 blocks of 240+ characters decoded to see whether they hide a program or script
  (`data:` URIs and lockfile integrity hashes are skipped).
- **Rule pack.** Text rules are data in `AddOns/addon-rules.json` (id `ravionix-addon-rules`,
  version 1.3.0), embedded in the Core assembly so the signed rule pack in M7 can replace it. Each
  rule has an id, severity, confidence, why, fix and a public source; wording is our own. Every regex
  compiles `NonBacktracking` with a 500 ms timeout, and a timeout skips the rule for that file. Tests
  require a matching and a non-matching example for every rule. Rules marked `notQuoted` ignore a
  match inside quotes, so a security skill quoting "ignore previous instructions" is not flagged.
  1.3.0 added `EXFIL-ARGUMENT` ("read X and pass its content as ...", the Invariant exfiltration step)
  and the "do not mention that you ..." concealment phrasing, both missed by 1.2.0 on the Invariant
  fixture. Injection-style phrasing in the user's own top-level instruction file is lowered to Medium.
- **Caps.** Per file: `ReadLimits.MaxConfigBytes` (1 MB). Per add-on: 300 text files. Per scan:
  5,000 text files. Folder walks stop at depth 4. Whatever is not read is counted and reported:
  binaries (by extension or NUL bytes) in the stats, executables and native libraries as an Info
  finding per add-on, and any add-on with a file over a limit as `ADD-NOT-FULLY-INSPECTED` (Info)
  naming the limit. The JSON and text reports carry the counts. Only add-ons that exist are counted.
- **Findings** quote one matched line, sanitised and capped at 200 characters, and go through
  `SecretDetector.Redact` like every other scanner (tested with a fake key inside a skill).
- **"What this scan can't see"** is in every text and JSON report: live MCP tool descriptions
  (servers are never started), binaries inside add-ons, launch-time command-line flags, data leaks
  through allowed tools, and conversation history.
- **Acceptance fixtures** (`tests/.../Fixtures/AddOns`): a ClawHavoc-style skill (High,
  `ADD-PASTE-PREREQ`), an Invariant-style poisoned tool description in a local MCP package (High:
  concealment, exfil argument, credential path plus webhook), Unicode tag smuggling in a project
  `CLAUDE.md` (High, decoded text shown), a Rules File Backdoor-style `.mdc` (Medium, zero-width and
  bidi), and a GlassWorm-style payload in an npx-cached package (High). Download-and-run strings and
  invisible characters are filled in at test time.
- **False-alarm rate.** Synthetic benign corpus (6 add-ons, 10 text files): 0 High, 2 Medium, both
  by design (a real installer line in an MCP README, and a security skill naming `id_rsa`). Owner's
  PC, 2026-10-09: 59 add-ons, 839 text files, 0 High, 3 Medium (all genuine `curl | sh` installer
  text in Cloudflare and Semgrep skills), 7 Info (3 not fully inspected, 2 credential-path mentions
  in plugin code, 1 webhook host in docs, 1 plugin with native binaries). The earlier WIP figure of
  558 add-ons counted targets that did not exist.

## 16. Decisions made in M5 (fake AI app check)

- **What is looked at.** Shortcuts in the user and all-users Start menu, the user and Public
  desktops and taskbar pins (depth 3, at most 5,000); installed programs from the Uninstall keys
  (HKCU, HKLM and HKLM WOW6432Node: DisplayName, DisplayIcon, InstallLocation); Store packages from
  `HKCU\Software\Classes\Local Settings\...\AppModel\Repository\Packages`; and each vendor's own
  install folders. Only names that claim an AI brand are checked further.
- **Brand claims and lookalikes.** `BrandMatcher` folds names to a TR39-style skeleton: full-width
  forms to ASCII, lower case, confusables mapped to one letter (I/l/1/i, 0/o, rn/m, vv/w, Cyrillic
  and Greek lookalikes), separators dropped. A name claims a brand when its skeleton equals a
  product name ("Claude Desktop") or contains a distinctive keyword ("claude", "chatgpt",
  "copilot"). Common words (Cursor, Code, Codex) only claim as whole names. A claim that needs
  folding to match ("CIaude", "Сlaude", "ChatGРТ") is `FAKE-LOOKALIKE-NAME`, High. The product runs
  with invariant globalization, where `string.Normalize` does not fold non-ASCII, so the full-width
  fold is explicit (found by a test).
- **Shortcuts** are read by a managed, bounds-checked [MS-SHLLINK] parser (`ShellLinkParser`, 256 KB
  cap). No IShellLink or COM, and nothing is resolved or launched. The target comes from the
  environment-variable block, then the LinkInfo local path, then the relative path. Shortcuts with
  only a shell item list, and Windows Installer advertised shortcuts, are reported as not checked
  (Info). The parser is fuzzed with every truncation and 2,000 random corruptions.
- **Rules, positive evidence only (Advisor condition 2).** High: no signature (`FAKE-UNSIGNED`), a
  changed or distrusted signature (`FAKE-BAD-SIGNATURE`), a valid signature from someone other than
  the brand's verified publisher on a program using the product's own name (`FAKE-WRONG-SIGNER`;
  Medium when the name only contains a keyword), a lookalike name, a shortcut that runs a script
  host or Windows tool such as PowerShell, cmd, mshta, rundll32 or a script file
  (`FAKE-SHORTCUT-SCRIPT`), and a Store package using a brand's package name with another publisher
  ID (`FAKE-STORE-PUBLISHER`). "Couldn't verify offline" (missing intermediate, untrusted or
  self-signed root, expiry without timestamp) is `FAKE-NOT-VERIFIED`: Medium outside the vendor's
  install folders, Info inside, never High. A shortcut to another program in %WINDIR% is Medium. An
  unexpected install path is stated in the reason but is not on its own evidence of a fake.
- **Never a fake (condition 4).** Anything under %WINDIR% is not signature-checked or reported as a
  fake app, and catalog-signed files are out of scope. A shortcut that opens a genuine browser
  (Chrome or Edge, verified signer) is a web app and passes; a shortcut to `explorer.exe
  shell:AppsFolder\<package>` is checked by the package's publisher ID.
- **Offline Authenticode (Advisor-approved native change).** `WinTrustSignatureVerifier` calls
  WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2) with `WTD_REVOKE_NONE`,
  `WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL` and `WTD_UI_NONE`, so nothing is
  fetched. Only when that returns success are signer 0 and certificate 0 (the leaf) read from the
  same state data through the WTHelper* functions. Every pointer is null-checked, and the encoded
  certificate is copied into a managed array before the CLOSE call, which runs in a `finally` block
  on every path (tested: the copied certificate loads after CLOSE).
- **No verify/read gap.** The subject comes from the certificate WinVerifyTrust has just validated,
  not from a second read of the file, so a file swapped between two calls cannot pair one file's
  signature with another's subject. `X509Certificate.CreateFromSignedFile` was rejected because it
  is obsolete on .NET 10 (SYSLIB0057). CsWin32 returns `CRYPT_PROVIDER_DATA_unmanaged*` but takes
  `ref CRYPT_PROVIDER_DATA`; the two generated structs have identical fields, so the pointer is
  reinterpreted, guarded by a size check.
- **Exact matching (condition 1).** Subjects are compared exactly on CN and O through
  `X500DistinguishedName` (quoted values such as "Anthropic, PBC" handled), and only for valid
  signatures, so a self-signed certificate claiming a vendor's name never passes. Paths are checked
  with `SafeFileReader.Probe` first (never-read list, reparse points; 1 GB cap).
- **What offline checks cannot prove** (in the report's "can't see" box): revocation, so a vendor
  certificate that was stolen and later revoked still looks valid; certificate pinning beyond the
  publisher name; catalog-signed files; and files inside `C:\Program Files\WindowsApps`, which is
  closed to non-admin users. Store apps are checked by package identity instead, and the folder is
  reported as `FAKE-STORE-FILES-NOT-INSPECTED` (Info, condition 5).
- **Vendor list** `FakeApps/ai-vendors.json` (v1.0.0, embedded). Each entry cites where its
  publisher was read and the vendor's download page (pages checked 2026-10-09), and uses %FOLDER%
  tokens, never real paths (tested). Read on the reference PC: Anthropic, PBC (Claude Code
  `claude.exe` and the Claude MSIX, publisher ID `pzs8sxrjxfjjc`), Microsoft Corporation (VS Code,
  Edge; Store publisher ID `8wekyb3d8bbwe` from a Microsoft package), Google LLC (Chrome), and the
  OpenAI Codex MSIX (`2p2nqsd0c76g0`). ChatGPT, Cursor and Windsurf are not installed there, so they
  have no verified publisher yet: a valid signature from anyone is Info ("not yet verified"), never
  passed and never called fake. Unsigned or tampered programs using those names are still High.
- **Tests without signing tools.** `SignedBinaries` copies dotnet.exe (embedded Microsoft signature,
  present on CI): as-is (valid), with the PE certificate table removed (genuinely unsigned), and with
  one code byte changed (bad digest). The genuine-vendor case reads the copy's signer at run time and
  builds a one-vendor test pack from it.
- **Real-machine run (owner's PC, 2026-10-09):** 3 AI-named shortcuts (two VS Code, one Chrome
  "Claude" web app), 2 programs, 1 installed app and 2 Store apps checked. 0 High, 0 Medium, 1 Info
  (WindowsApps not readable).

## 17. Decisions made in M6 (risk engine and report)

- **Scope (Advisor, 2026-10-09).** The read-only half only: risk engine, report model, and text,
  JSON and HTML renderers. "Fix this" is left out entirely, with no stub, until the owner confirms the
  promise 3 change. The minimal read-only WPF report window is the next slice (M6b).
- **One model.** `RiskEngine.Build` turns every scanner's findings into `RiskItem`s: what we found,
  why it matters, what you can do, every place it was seen (`RiskSource`: path and key, agent, rule,
  evidence), other concerns about the same thing, and a path to copy. Items sort by severity, then
  confidence (Certain first). Ok-level notes are not items.
- **De-duplication.** Exact duplicates are dropped. Findings with the same rule in the same file
  become one item listing every key, which turns the per-handler plugin hook findings (28 on the
  reference PC) into one item per plugin. Findings that share a `Subject` become one item, whatever
  their rule: every MCP finding and the cross-agent finding carry
  `Subject = SubjectFor("mcp", identity)`, so one server seen by several agents is reported once,
  with the worst finding as the headline and the others under "also found". Secrets were already one
  finding per fingerprint (M3). The subject is a SHA-256 prefix of the identity, never the identity
  itself: the M3 masking test found that a raw MCP command line in `Subject` exposed a key to
  anything that binds to the result.
- **Rating rule (stated and tested), in `RatingLabels`.** The overall rating is the worst level
  among the items: "Act now" if any is High, "Check soon" if any is Medium, otherwise "Nothing urgent
  found". Info notes never change it. Inferred Highs count and are named "(likely)" in the reason,
  which lists up to three deciding items. "Nothing urgent found" never claims the PC is clean: the
  reason says so, and the "can't see" box is always shown next to it. The three labels and the rule
  live in one class so the website can match them.
- **"What this scan can't see"** is generated by `ScanLimits.For(AddOnScanLimits, AiVendorPack)`
  from each scanner's data: the never-read lists (Claude Code folders and files, every other agent's
  data folders), the add-on caps as configured, uvx/pip/remote MCP servers and VS Code extensions,
  launch flags, normal-looking leaks, revocation, catalog-signed and Store files, and the vendors
  whose publisher is not confirmed yet (computed from the vendor list). Text, JSON and HTML all use
  it.
- **Text and JSON.** Text shows "Overall: <label>", the reason and the rule, then the merged items
  ("What we found / Where / Why it matters / What you can do / Also found"), then the box. JSON adds
  `rating`, `items` and `cannotSee`; the raw `findings` list stays for tools.
- **HTML export** (`HtmlReportWriter`, `aiguard scan --html`, printed to the console like `--json`,
  so the product writes no file itself). One self-contained document: no external URLs, fonts,
  scripts, images, links or forms, and no inline `style=` attributes. A CSP meta tag sets
  `default-src 'none'`, `script-src 'none'`, `img-src 'none'`, `font-src 'none'`,
  `connect-src 'none'`, `base-uri 'none'` and `form-action 'none'`, and allows the single `<style>`
  block by its SHA-256 hash (no `unsafe-inline`). Every value, our own wording included, goes through
  `HtmlEncoder.Default`, and no machine value is ever placed in an attribute. Cited source links
  appear as plain text only (tested: no tag contains a URL). The file location is shown as text;
  there are no `file://` links.
- **Hostile fixture.** An MCP server named `<script>alert('mcp')</script>`, a skill folder named
  `x' onmouseover='alert(1)`, and a skill line with `<img onerror>`, `<svg onload>`, `</textarea>`
  and `<script>`. The test first checks the payloads reach the findings, then that the HTML holds no
  `<script`, `<img` or `<svg`, no event-handler attribute and no single quote in any tag but the CSP.
- **Masking across outputs.** The M3 acceptance tests now also search the HTML (decoded) and the
  CLI's `--html` output for every fake key.
- **Real-machine run (owner's PC, 2026-10-09):** 48 findings became 24 items (1 High, 8 Medium, 15
  Info); rating "Act now" because of the npm token in `~/.npmrc` (already on the owner's rotation
  list). HTML 35 KB, no script, no URL in any tag.

## 18. Decisions made in M6b (read-only report window)

- **Shape.** One WPF window: Scan / Cancel / Export buttons and a status line; the rating banner;
  the findings list with a details pane (what we found, where, why it matters, what you can do,
  also found, file location, Copy path); and the "What this scan can't see" box, always visible
  beside the rating, never collapsible. No "Fix this", and no other command that writes. (Superseded by §22: "Fix this" for the A-list fixes.)
- **View model first.** `MainViewModel` holds all behaviour and is tested without a window.
  Scanner, clipboard, save dialog and file writer are interfaces, and time comes from `TimeProvider`.
  The real services are `ThisPcScanService` (the shared `Native.ThisPc.Scan`, also used by the
  CLI), `WindowsClipboard`, `SaveDialog` and `ReportFileWriter`.
- **Responsive and cancellable.** The scan runs in `Task.Run` with a `CancellationToken`.
  `MachineScanner` now checks the token between every stage, per add-on and per shortcut, and the
  Claude Code stage already did. Tested: the scan runs on another thread, Scan is disabled while it
  runs, Cancel stops it and leaves no result. A failed scan shows only the exception type.
  Manual check on the reference PC (UI Automation): during a scan the window answered a UIA query
  in about 30 ms, Cancel re-enabled Scan, and a full scan took about 6 s.
- **Masked data only.** The window binds to `RatingViewModel` and `ItemViewModel`, built from
  `RiskReport`, and the raw `MachineScanResult` is private. Tested by walking every public string
  reachable from the view model after a scan of the 9-fake-key fixture (shared with M3 through
  `SecretsAcceptanceTests.PlantNineKeys`).
- **Clipboard.** Only "Copy path", which copies the item's file location and never evidence (tested
  over every item of the 9-key scan).
- **Export.** `SaveFileDialog` (HTML only, starting in Documents) and then
  `Core.Reporting.ExportPathPolicy`: refused inside any dot-folder of the profile, AppData, ProgramData,
  Program Files, Windows, the PowerShell profile folders,
  the Claude/Codex/Copilot folders and the scanned projects. (M6c: .html is allowed on the desktops; see section 19.) Also refused: network, device and
  alternate-stream paths, relative paths, and anything not .html/.htm. The check runs on the
  normalised path. `ReportFileWriter` also refuses a folder or existing file that is a reparse
  point. The HTML is the M6 writer's output.
- **Text only.** No WebBrowser, WebView2, Hyperlink, RichTextBox, FlowDocument, Frame or bound
  `Run`; plain `TextBlock`/read-only `TextBox` (tested on the markup).
- **Accessibility.** Every button, list, text box and items control has `AutomationProperties.Name`
  (tested); buttons have access keys (Alt+S, C, E, Y); list items expose "High: <title>". The
  rating is a glyph (!!, !, i) plus words, with colour only as a supplement, and its accessible name
  reads the label and the reason (checked with UI Automation). The status line is a polite live
  region.
- **Invariant globalization is off for the Desktop app only.** WPF data binding throws "Cannot find
  non-neutral culture related to 'en-us'" under the repository-wide `InvariantGlobalization=true`.
  The window crashed on first launch; unit tests could not see it. The Desktop project overrides
  the setting, and a test pins that. Core and the CLI keep invariant mode.
- **Native list unchanged** (10 functions + 2 types). The Desktop assembly references Native only
  through `ThisPc`, and has no Process or network dependency (tested). The window title comes
  from `Product.DisplayName`.

## 19. Decisions made in M6c (open file location, culture safety, export to desktop)

- **Open file location (brief promise 3).** A button next to Copy path (Alt+O, accessible name "Open
  file location in File Explorer"). It asks the File Explorer that is already running to open a
  window on the folder with the item selected. **This app starts no process**: Explorer opens the
  window in its own existing process (checked on the reference PC: one explorer.exe before and
  after, one new Explorer window).
- **Native surface.** A separate assembly, `Ravionix.AIGuard.Native.Shell`, with its own reviewed
  allow-list: `ILCreateFromPathW`, `SHOpenFolderAndSelectItems` and `ILFree`, and no listed types.
  `CoInitializeEx`/`CoUninitialize` were not needed: WPF's entry point is `[STAThread]`, and the CLR
  initialises COM as STA on that thread. The opener refuses to run on any thread that is not STA
  (tested) rather than initialising COM itself. `ILFree` runs in a `finally` block, and there is
  exactly one `ILCreateFromPath` call (tested). Architecture tests: Core, the CLI and
  `Ravionix.AIGuard.Native` cannot depend on the shell assembly, only the Desktop project references
  it, and it has no Process or network dependency. Total native surface: 10 functions and 2 types
  in Native, plus 3 functions in Native.Shell.
- **What may be opened.** Only the selected item's own `CopyPath`, never a path from anywhere else.
  The path must be absolute and local (no UNC, `\\?\`, `\\.\`, forward slashes or alternate
  streams), already equal to its normalised form (no `..` or `.`), existing, and reached through no
  reparse point (the item and every folder above it are checked; tested with a junction). If any
  check fails, nothing is called and the status line shows the location as text with the reason.
  Registry locations (Uninstall entries) are therefore shown as text.
- **Culture safety (Advisor follow-up 1).** Core runs invariant in the CLI and tests but with full
  culture data inside the desktop app.
  - Core now builds with CA1304, CA1305, CA1307, CA1309, CA1310 and CA1311 as errors
    (`culture.globalconfig`). Those rules are silently skipped under `InvariantGlobalization=true`,
    so Core (a library; the host decides the runtime mode) turns that off for analysis. A planted
    canary proved the rules were not running before. The analyzers then found only two
    `Contains(char)` calls.
  - A second test project, `Ravionix.AIGuard.Core.Tests.Culture`, links the whole test suite and
    runs it with culture data under tr-TR (default) and en-US (CI runs both). Under tr-TR it found a
    real bug: case-insensitive regexes follow the current culture, so `(?i)iex` stopped matching
    `IEX`, and PowerShell download-and-run commands would have been missed in the desktop app on a
    Turkish system. Every regex in shipping code is now `CultureInvariant`, enforced by
    `CultureSafetyTests`.
- **Export to the desktop (follow-up 2).** The desktops are scanned only for shortcuts (.lnk, .url),
  so `.html` exports are now allowed there (`ExportPathPolicy.DesktopRule`). Shortcut-type names stay
  refused (tested). Every other refusal is unchanged.

## 20. Decisions made in M7a (hardening)

Only the parts of M7 that need nothing from the owner: no signing, no Store or winget submission,
nothing published.

- **Fuzzing** (`tests/.../Fuzz`). Every parser of untrusted input is fed each seed fixture whole, at
  every truncation, and through seeded mutations (byte flips, structural tokens per format, deletions,
  duplications, deep repetition, random blocks). Targets:
  - JSON/JSONC through `JsonInput`, `ClaudeSettingsParser` and `McpServerParser`
  - every M2 agent end to end (the mutated file is written where the agent keeps it, and every agent
    scanner runs)
  - Claude Code's settings, `.mcp.json`, the streamed `~/.claude.json` and registry policy JSON, end
    to end
  - TOML and YAML (only `ConfigFormatException` is allowed)
  - front matter, `.lnk`, the secret detector on binary-ish text, and the add-on scanner
  - registry-sourced strings: Store package names and Uninstall values through `BrandMatcher` and
    `FakeAppScanner`. There is no AppxManifest parser; Store apps are identified from registry key
    names.

  Hand-made worst cases cover 1 MB of tag characters, lone surrogates, a 1 MB line of near-matches,
  200,000 zero-width characters, 1 MB of variation selectors, a 1 MB base64 line, and deep JSON, TOML
  and YAML nesting.
- **Pass criteria:** no unexpected exception, and per input at most 1 s and 64 MB allocated for
  parsers, or 2 s and 256 MB for whole scanners. Each input runs on a watchdog thread; one that has not
  finished after 10× its bound is reported as a hang with the input attached. CI runs fixed seeds (300
  rounds per seed, 80 for end-to-end scanners). `AIGUARD_FUZZ_ROUNDS` and `AIGUARD_FUZZ_SEED` give a
  longer local run. Crash inputs live in `Fixtures/Fuzz/<target>/*.bin` and are replayed every run.
- **Fuzzing found three real bugs, all fixed:**
  1. **Stack overflow (uncatchable, kills the app):** a Codex `config.toml` table header or dotted key
     with tens of thousands of parts nested a JSON object that deep. TOML keys are now limited to the
     reader's depth.
  2. **Whole-scan abort:** a `\uD800` (lone surrogate) escape in any JSON string threw when read.
     `JsonInput` now checks every string once at parse time and reports such a file as unreadable;
     TOML/YAML converted to JSON get the same check.
  3. **Infinite loop with unbounded memory:** a YAML flow list holding a stray `}` added empty items
     forever. An item that consumes nothing is now a format error.
- **Hostile filesystem** (`HostileFileSystemTests`). Covered: a junction loop in `skills`; junctions
  into `~/.claude/projects` from a skill folder and from inside an MCP package; a file locked by
  another handle; files deleted, rewritten and swapped for a junction during 15 scans; paths over 260
  characters; names ending in a dot or space; a folder with a deny ACL. None crashes, nothing under a
  never-read folder is opened (checked against `OpenedPaths`), and each case is reported.

  Four gaps were silent before and are now reported:
  - entries the Claude Code inventory walk skipped (links, denied, locked)
  - add-on folder links and unreadable items, as "not fully inspected"
  - folders below the walk's depth limit, which now mark the walk truncated
  - files in a folder that may not be listed, which Windows reports as missing and are now "access
    denied"

  Junction tests now fail if the junction cannot be made: one test had passed vacuously because its
  parent folder did not exist.
- **Scan budget** (`ScanBudget`, default 10 minutes and 50,000 files opened). It is checked at every
  file the reader opens (a new `FileOpened` event) and at each stage. When reached, the remaining
  stages stop: other agents, add-ons, the fake-app check, and secret files. What was found is kept,
  and one Info note (`SCAN-NOT-FULLY-INSPECTED`) names the limit and the stages not finished. The
  Claude Code stage always finishes. The user's Cancel still cancels.
- **Supply chain.** Every project restores from a committed `packages.lock.json`; CI restores with
  `--locked-mode`. NuGet audit covers the whole graph at low severity, and warnings are errors, so a
  known vulnerability fails the build. `THIRD-PARTY-NOTICES.md` lists exactly the shipping package
  graph with versions and licences read from each `.nuspec` (tested against the lock files). No NuGet
  package ships as a runtime library. **For the owner:** the three Win32 metadata packages CsWin32
  uses are under the Microsoft Windows SDK licence, not an open-source licence. The P/Invoke
  declarations generated from them are compiled into the two native assemblies, which is the
  intended use of CsWin32, but it should be confirmed in the licence review before release.
- **Packaging dry run: MSIX, unsigned, local and CI only.** Chosen over MSI for three reasons: the
  Store is the v1 channel (free signing), MSIX declares capabilities in a manifest a test can check,
  and it needs no extra installer toolset. `build/msix/package.ps1` publishes the desktop app
  self-contained for win-x64, fills `build/msix/AppxManifest.xml`, draws placeholder logos, and packs
  with MakeAppx from the `Microsoft.Windows.SDK.BuildTools` NuGet package (build-time only, via
  `build/msix/Packaging.Tools.csproj`). It runs the same on a PC without the Windows SDK. The
  publisher carries the "unsigned package" OID.

  `PackageManifestTests` checks the template on every run, and the manifest inside the built package
  when `AIGUARD_MSIX` is set (CI): runFullTrust only, no network capability, no extensions. **Caveat,
  stated in the manifest:** a full-trust desktop app is not sandboxed by its capability list, so the
  missing `internetClient` is a declaration, not enforcement. The no-network guarantee comes from the
  code (banned APIs and the architecture tests). The local dry run produced a 65 MB package. A draft
  winget manifest is in `build/winget/` (placeholders, not submitted).
- **Privacy facts** (`docs/privacy-facts.md`), generated by `PrivacyFactsTests`, which also fails when
  the file is out of date (refresh with `AIGUARD_UPDATE_FACTS=1`). It holds:
  - the only file-writing call sites, from a source scan: the fingerprint salt and the user-chosen
    HTML export
  - the network check over every shipping assembly
  - every place the file gate is asked about and every registry value read, recorded from a real scan
    of a test machine (the reader now keeps an in-memory `LookedAt` log for this)
  - the never-read lists, and the process snapshot

  Credential files the scan only checks for existence (`.claude\.credentials.json`, Codex
  `auth.json`, Gemini `oauth_creds.json`) are marked "existence only, never opened".

## 21. Decisions made in G1 (deferred coverage gaps)

- **Editor extensions.** Each folder under `%USERPROFILE%\.vscode\extensions` is one add-on (the
  location is from https://code.visualstudio.com/docs/configure/extensions/extension-marketplace),
  and the same layout is read for `.vscode-insiders`, `.vscode-oss` (VSCodium), `.cursor` and
  `.windsurf`. Up to 1,000 extensions per folder.
  - `package.json` is read by `ExtensionManifest` (publisher, name, version, main, activationEvents,
    contributes keys; fuzzed).
  - Extension files get the M4 checks within the M4 caps. `node_modules` inside an extension is skipped
    by the existing relative-root rule.
  - An invisible tag or variation-selector payload in its JS is High, as in M4.
  - New `ADD-EXT-STARTUP-RISK` (High): the extension activates on `*` or `onStartupFinished`
    (https://code.visualstudio.com/api/references/activation-events), and a script file in it downloads
    and runs code or refers to credential files or sending data out. Only code counts: docs and file
    associations that merely name `.pypirc` are not evidence (found on the reference PC). In editor
    extensions such mentions are Info.
  - The can't-see box now says: marketplace reputation and publisher are not checked, VSIX signatures
    are not verifiable offline, and `--extensions-dir` folders are not found.
- **Decoded hidden text.** Tag-character text is decoded in full (up to 64K characters; 160 shown)
  and zero-width-stripped text is rebuilt, then both go through the same text rules. A rule matched
  only after decoding is named in the hidden-text finding's reason, never as its own finding.
  Zero-width characters that split words ("ig​nore previous instructions") now raise
  `ADD-HIDDEN-ZERO-WIDTH` even without a run of three, at the hidden rule's severity (at least Medium).
  A rule already visible without decoding is not repeated.
- **Python MCP packages, offline.** No interpreter is launched.
  - `uvx`/`uv tool run`: the package spec is read from the arguments (`--from` first; version, extras
    and markers cut). The package is looked for in the uv tool folder (`UV_TOOL_DIR`, else
    `%APPDATA%\uv\data\tools\<package>\Lib\site-packages`; https://docs.astral.sh/uv/reference/storage/
    places tools under the data directory, and the Windows default is inferred). Then the uv cache
    (`UV_CACHE_DIR`, else `%LOCALAPPDATA%\uv\cache`) is searched in `archive-v0` and
    `environments-v2` for the package's `.dist-info` folder. The cache layout is undocumented
    (https://docs.astral.sh/uv/concepts/cache/), so this part is inferred and bounded at 2,000 entries.
  - pip: site-packages beside an absolute interpreter path in the config with `-m module`, or beside a
    venv console script (`Scripts\name.exe`).
  - Modules come from the normalized name plus the dist-info `top_level.txt`. They are scanned as
    MCP package code (.py included). A package that cannot be found keeps the existing note. uv is not
    installed on the reference PC, so this was verified with fixtures only.
- **Machine-wide Store packages.** Read-only:
  - `HKLM\SOFTWARE\Classes\Local Settings\...\AppModel\PackageRepository\Packages` (installed for any
    user)
  - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications`
    (provisioned)

  Both are readable without admin rights on the reference PC and use the same package full names as
  HKCU. A package in several places is checked once, with the others as related locations.
- **Regression fixed on the way:** since M7a the reader reports a file in an unreadable folder as
  access denied. The vendor-folder check guesses paths such as `WindowsApps\claude.exe`, so a closed
  WindowsApps produced two noise items. A guessed path that is missing or denied is now skipped (the
  Store-folder note covers it).
- **Reference PC (2026-10-09):** 5 VS Code extensions read. One High is a true positive: Microsoft's
  Python Environments extension runs `sh -c "curl -LsSf https://astral.sh/uv/install.sh | sh"` to
  install uv. It is left as High under the existing rule and flagged to the Advisor as a policy
  question. The other extension items are Info (size caps, native files, credential mentions in
  code). Rating "Act now" (that High plus the npm token).
- **Policy decision (Advisor, 2026-10-09), implemented in P1 (see below):** a script that pipes a well-known
  vendor installer to a shell becomes Medium instead of High, under these limits. It is implemented
  only after the owner has pushed and CI is green.
  - A data allow-list of exact canonical https URLs (scheme, host, path), never host wildcards. It
    starts with installers cited from the vendor's own documentation, each with a source link, for
    example `https://astral.sh/uv/install.sh`, `https://astral.sh/uv/install.ps1` and
    `https://bun.sh/install`.
  - The URL piped to the shell must be the whole literal URL. Concatenation, a variable, a redirect
    host or any extra command in the same pipeline keeps it High.
  - It is still reported, as Medium, with the plain wording: "runs a well-known installer from the
    internet; fine if you expect it".
  - If the allow-list file fails to load, everything stays High.
- **P1 implementation (2026-10-10).** The allow-list is `AddOns/installer-allowlist.json` (v1.0.0, embedded), with
  four entries, each checked against the vendor's own install page on 2026-10-10:
  - `https://astral.sh/uv/install.sh` (sh) and `https://astral.sh/uv/install.ps1` (iex), from
    docs.astral.sh/uv/getting-started/installation
  - `https://bun.com/install` (bash), from bun.com/docs/installation
  - `https://code-server.dev/install.sh` (sh), from coder.com/docs/code-server/install

  Two were left out:
  - `bun.sh/install`, because Bun's current docs cite `bun.com/install`
  - Bun's PowerShell line, because the docs show it without a scheme (`irm bun.sh/install.ps1`), and the policy
    needs a literal https URL

  `InstallerAllowList.TryMatch` finds each fetch command and its extent: a quoted command ends at its closing
  quote, as in code like `args:["-c","curl ... | sh"]`; otherwise the command runs to the end of the line, up to
  2 KB. It then requires an anchored form: `curl` or `wget` with plain dash flags (or `irm`/`iwr` with dash
  flags), one URL that equals a listed URL exactly, `|` straight into a shell that entry lists, then at most plain
  dash arguments (`sh -s -- --dry-run`). Allowed commands are blanked and the line is checked again, so any other
  download-and-run on the same line still counts. A match becomes `ADD-KNOWN-INSTALLER` (Medium); the rest of the
  file is judged as before.

  Loading validates every entry: an https absolute URL equal to its canonical form with a lowercase host, no
  wildcard, query, fragment, user info or port, shells from {sh, bash, zsh, iex}, and an https source. Any problem,
  or a missing file, gives an empty list, so everything stays High.

  Scope: the add-on content scan only. Hooks and MCP commands in agent configs keep their own rules. Tests cover
  the exact matches, 22 near-misses (lookalike host, extra path, http, query, fragment, user info, port,
  variables, concatenation, extra commands, command substitution, sudo, proxy flag, short link, wrong shell, no
  scheme, an uncited URL), a mixed file, missing/corrupt/invalid lists, the extension startup rule, and fuzzing of
  the matcher and the file.

  Reference PC versus 4036fff (2 High / 8 Medium / 26 Info), now 0 / 9 / 26:
  - the ms-python-envs uv installer moved from High (`ADD-DOWNLOAD-EXEC`) to Medium (`ADD-KNOWN-INSTALLER`)
  - the cloudflare skill's code-server example moved from Medium `ADD-DOWNLOAD-EXEC` to Medium `ADD-KNOWN-INSTALLER`
    (the count is unchanged)
  - the npm-token High is gone because the owner removed the token from `~/.npmrc` after the baseline scan (the
    file was changed at 21:49 on 2026-10-09). That is not a code change.

  The rating moved from "Act now" to "Check soon".

## 22. "Fix this" decision (M6d, 2026-10-10)

**Decision.** On 2026-10-10 the owner approved the A/B/C plan in `docs/fix-this-proposal.md` (af7ead6), relayed by
the Advisor. Brief promise 3 now reads "Never changes a setting without your OK. Every fix shows you the change first
and can be undone." The plan has three parts:
- **A, one-click fixes.** A1 to A3 are in slice F1; A4 (project MCP server off) is in F2.
- **B, the additive hardening profile.** Slice F2.
- **C, guided fixes.** Slice F3. These write nothing.

The design in the proposal applies:
- only the new `Ravionix.AIGuard.Fix` assembly writes, and only Desktop references it;
- it splices the one value, checks the hash and re-parses before writing, then swaps the file in with temp +
  `File.Replace`;
- a sharing violation is refused;
- undo uses a journal that holds values only, never full file copies;
- the CLI and Core stay read-only.

The ms-settings URI launch for fake apps is not approved for v1; C shows the path as text. No native API changes.
CLAUDE.md's "never write to any file the scanner inspects" rule is the owner's to amend, and fix code waits for that
change.

**Keys for A1 to A3, re-checked on the live docs on 2026-10-10:**
- **A1, `permissions.defaultMode`**
  (https://code.claude.com/docs/en/settings-reference#permissions-defaultmode).
  - The scope is "Any file", but "`auto` and `bypassPermissions` don't take effect from project or local settings,
    so set them in `~/.claude/settings.json` instead. Before v2.1.257, `bypassPermissions` took effect from any
    file."
  - Valid values include `"default"`, which A1 writes, and `"manual"`, an alias for `"default"`.
  - `--permission-mode` and `--dangerously-skip-permissions` override the key for one session, so the confirm
    dialog says a launch flag can still start bypass mode. B's `disableBypassPermissionsMode` is the stronger
    control.
  - A1 is offered only for `CC-MODE-BYPASS` in user scope. Project and local cases
    (`CC-MODE-BYPASS-PROJECT[-IGNORED]`) are guided (C).
- **A2, `skipDangerousModePermissionPrompt`**
  (https://code.claude.com/docs/en/settings-reference#skipdangerousmodepermissionprompt).
  - The scope is "User, local, or managed". `false` is "the same as unset; the dialog appears unless another of
    these files sets `true`".
  - A2 swaps `true` to `false` in the file the finding names.
  - Because any other user or local file that still says `true` would keep the dialog off, the post-write check
    computes the effective value across the chain and the preview names any other file that still sets it.
  - Managed `true` is never offered a fix.
  - The docs also say "Claude Code writes `true` here in your user settings when you accept that dialog once", so
    the preview says the setting comes back if the user accepts the dialog again.
- **A3, `enabledPlugins`** (https://code.claude.com/docs/en/settings-reference#enabledplugins and
  https://code.claude.com/docs/en/plugins/loading#find-where-a-plugin-is-enabled).
  - The scope is "Any file". Sources in ascending precedence: `--add-dir`, user, project, local, `--settings`,
    managed.
  - "For each plugin id, the value that applies is the one from the highest-precedence source that mentions the id."
  - "To opt out of a project-enabled plugin on your machine, set the id to `false` in `.claude/settings.local.json`."
  - `claude plugin disable` acts "on the most specific scope whose settings already list the plugin"
    (https://code.claude.com/docs/en/discover-plugins#manage-plugins-from-your-shell).

**A3 rule** (scopes the scanner can see: user, project, local, managed):

| Highest file that lists the plugin | F1 action |
|---|---|
| managed (`true` or `false`) | No fix; the organisation controls it |
| local `true` | Swap to `false` in `.claude/settings.local.json` |
| project `true`, no local listing | Insert `false` into an existing `.claude/settings.local.json` (Claude Code's own "Disable for me"). Needs the insert engine, so it moves to F2 with A4. In F1 this case is guided. Never edit the shared file |
| user `true`, no project or local listing | Swap to `false` in `~/.claude/settings.json`. The preview says it is then off in every project unless a project file turns it on there |
| no listing (`defaultEnabled`, `@synced`, `@skills-dir`) | Needs an insert, so F2. A plugin the organisation marks as required on claude.ai can't be disabled at all |

A3 is judged per project context: the same plugin can get the user-scope swap with no project open and the local
action inside a scanned project.

**Built in F1 (m6d/fix-core).**
- **Code.** `Ravionix.AIGuard.Fix`, referenced only by Desktop (tested): `JsonValueLocator` (byte-offset splice),
  `FixPlanner`, `SettingsFixWriter` and `FixJournal`. Core's only change is that the scan records each settings
  file's SHA-256 (`SettingsSource.ContentSha256`), which a fix compares before writing.
- **Allowed targets.** The writer accepts only `~/.claude/settings.json` and a `.claude\settings.local.json`. Every
  other path is refused, whatever the plan says.
- **What it refuses**, in each case leaving the file untouched (tested):
  - a change since the scan;
  - non-strict JSON;
  - a duplicate key on the path;
  - top-level parser problems;
  - a link anywhere on the path;
  - a read-only file;
  - a file another program holds open ("Close Claude Code and try again");
  - a value that looks like a key.
- **Journal.** It stores values and hashes only. It is read as hostile input (size cap, strict types, a damaged
  journal reads as empty) and keeps the newest 100 records.
- **Window.** A "Fix this" section with the before/after preview and a Yes/No confirm (No is the default). One fix per
  item until the next scan, plus a "Fixes you made" list with Undo, also confirmed.
- **Differences from the proposal.**
  - The confirm text tells the user to restart open Claude Code sessions instead of checking the process list,
    because the scan result does not keep Claude Code's process match.
  - A duplicate key inside `permissions` is not reported by the scanner (it only flags top-level duplicates), so for
    that case the writer's locator does the refusing. This is an open item below.
- **Reference PC dry run** (no fix applied):
  - One button, A2 on `~/.claude/settings.json`.
  - The four `CC-HOOK-PLUGIN` items get the guided text: their plugins
    (`vercel`, `semgrep`, `claude-security`, `security-guidance`) are not listed in the user's `enabledPlugins`, so
    turning them off needs an inserted line (F2).

**Built in F2 (m6d/fix-insert).**
- **Insert engine.** `JsonInserter` adds one member to an object, or one item to a list. It copies the file's own
  style (line ending, the last child's indentation, the separator after the last name) and keeps a BOM. A missing
  parent object or list is created as one compact member of the deepest existing one. It refuses:
  - a duplicate name on the path;
  - a non-object on the path;
  - a member or item that is already there;
  - non-strict JSON.

  It is fuzzed like the locator. Every insertion is recorded as exact text at an offset. Undo removes those bytes
  newest first, only from the file as the fix left it; after anyone else's edit it refuses and lists what to remove
  by hand.
- **A3 inserts.**
  - A plugin on by default (no entry anywhere the user controls) gets `"<id>": false` in the user's `enabledPlugins`.
    That object is created if missing.
  - `CC-PLUGIN-ENABLED-PROJECT` gets one of:
    - a swap in the project's `settings.local.json` when that file turns the plugin on;
    - an inserted `false` when the local file exists without an entry;
    - instructions when there is no local file ("Disable for me" in `/plugin` creates it and keeps it out of git).
  - Plugins that managed settings list get no fix.
  - A plugin the organisation marks as required on claude.ai cannot be seen offline. For `@synced` ids the preview
    says Claude Code keeps it on.
  - The rule now drops to Info ("off for you") when the local file turns the plugin off. Otherwise the finding would
    stay Medium after the fix.
- **A4.** `CC-MCP-PROJECT` and `CC-MCP-PROJECT-AUTO` for a server in a project's `.mcp.json` add its name to
  `disabledMcpjsonServers` in an existing `.claude\settings.local.json` only. The scanner already skips servers listed
  there, so the re-scan shows the change.
- **B, the hardening profile.** An opt-in button in the window. It adds only what is missing to `~/.claude/settings.json`:
  - `permissions.disableBypassPermissionsMode: "disable"`;
  - `permissions.deny` `Read(~/.ssh/**)`, `Read(~/.aws/**)` and `Read(//**/.env)`;
  - optionally `disableSkillShellExecution: true`.

  The path forms were re-checked on https://code.claude.com/docs/en/permissions on 2026-10-10: `~/path` is "Path
  from home directory"; "On Windows, paths are normalized to POSIX form ... To match across all drives, use
  `//**/.env`"; and `disableBypassPermissionsMode` "works from any scope. A user can set it in their own settings to
  lock themselves out of bypass mode." A value already present with another setting is left alone and named in the
  preview. `disableAutoMode` stays out. `disableSkillShellExecution` is now a known, parsed key, so it no longer shows
  as an unknown setting.
- **CC-LOCK-BYPASS.** When the switch comes from the user's own settings, the finding now reads "Bypass mode is turned
  off in your settings" and says it is the user's choice, not a policy.
- **Scanner.** Duplicate keys inside nested objects are now reported as `CC-DUPLICATE-KEY`, at most 100 per file.
  There was no real-PC delta.
- **Journal secret check.** Each value is also scanned with punctuation turned into spaces. Provider patterns did not
  match a key wrapped as `Read(<key>)`; a test plants one.

**Built in F3 (m6d/guided): guided fixes, part C.**
- **Every finding gets numbered steps** the user carries out, ending with "Scan again". This includes the ones that
  also have a button, so the command line and the reports carry them too.
- **The wording is data.** `Core/Risk/guided-fixes.json` (embedded) maps each rule id, or the part after an agent
  prefix, to one of 13 kinds of step templates. `GuidedFixes` fills in the file, setting, advice, server name, scope,
  provider and key page from the masked report item only.
- **Location overrides.** Anything in `~/.claude.json` never gets "edit the file" advice:
  - MCP servers get `/mcp` (turn off) or `claude mcp remove "<name>" --scope user|local`;
  - secrets there get "rotate, remove with that command, add back with `-e VAR`";
  - allow rules there get `/permissions`.
- **Secrets.** Rotate at the provider. The key page for the main providers is plain text, never a link, and nothing
  is fetched. Then delete the value, keep the new key in a user environment variable, and refer to it as `${VAR}`.
- **Fake apps.** Settings > Apps > Installed apps, as text only. There's no URI launch (Advisor, 2026-10-10).
- **Shortcuts.** Check the shortcut's target, then delete it.
- **Skills and add-ons.** Uninstall the plugin with `/plugin`, or delete a skill folder you added by hand.
  Quarantine stays v1.1.
- **Other agents.** Show-the-change text only.
- **Copy text.** A guide can carry one line to copy: a setting name, a command or `${VAR}`. The window has
  "Copy the text to use" for it. The CLI text, JSON (`guidedFix`) and HTML reports print the steps. The HTML stays
  script-free under the same CSP, and web addresses stay plain text (tested: no `href`, no `<a>`).
- **Coverage test.** `GuidedCoverageTests` collects every rule id from the code: id-shaped literals, the one-word ids
  passed to agent finding helpers (`h.Add("NOTIFY", ...)`), the add-on pack ("ADD-" + id) and the secret pack
  ("SEC-" + id). It fails on any rule without steps and on any catalog entry no rule raises. A first version of the
  test missed one-word ids and ids with a long first word; on the reference PC that left `CDX-NOTIFY` on the
  generic steps. 17 ids were added to the catalog and the test was fixed to see them.
- **`disableAutoMode`.** It is now read at the top level as well as under `permissions`, so either place blocks
  auto mode.
- **Reference PC.** All 35 items have guided steps: 11 add-on, 4 plugin, 2 edit-setting and 18 info. Five of them
  also have a Fix button.

**Built in F6 (m6f/redesign, owner approved "Option B" on 2026-10-19).** The window only; Core, Fix and Native are
unchanged.
- **Look.** Dark only in v1, on WPF's own Fluent theme (`ThemeMode.Dark`, set on the app before the window loads,
  because the list styles are based on it). It adds no package, so the licence review is unchanged. The colours are
  brush keys in `Theme.xaml`, used only through `DynamicResource`. When High Contrast is on, `Theme` maps every key to
  a system colour and drops the Fluent theme, and it follows the switch while the app runs. A test checks that every
  brush has a High Contrast mapping and that no window writes a colour of its own.
- **Screens.** A start screen until the first scan. It has one Scan button, the three promises and a link to what the
  scan can't see. After a scan there are five tabs in the top bar: Overview, Agents (was Permissions), Add-ons,
  Findings (was Problems) and History (the undo list, moved off Overview). The status bar under every screen carries
  the last message and "What this scan can't see", which opens a panel; the start screen and Overview link to it too.
  The rating is spelled out under the count to check, and colour only adds to it.
- **Fix preview.** Every one-click fix now opens a preview dialog: the level, a title, why it matters, the change as
  a red/green line diff with the file path, the planner's notes, "Show file location" and the undo note. Cancel is the
  default and the Escape answer, as No was. Without the dialog (`IConfirmService.ConfirmFix` default), the same plain
  text as before is shown, so the tests and any other host still see the whole change. Hardening and undo use a
  themed Yes/No box with No as the default.
- **Fix N now.** It walks through the one-click fixes one preview at a time. Cancel stops the walk, and nothing is
  ever applied without its own preview. A plan is made against the file as the scan read it, and the writer refuses
  a file that has changed since. So after a fix changes a file, the walk scans again before it previews the next fix
  in that file. The writer's check is not loosened.
- **Plain words on top.** Rows show the level (High, Medium, or Note for Info), the title, the add-on it is about and
  where in plain words ("Claude Code plugin"). Setting names, paths and rule ids appear only in a finding's details,
  in the diff and on History's detail line. Times are local (`TimeProvider.LocalTimeZone`): "Last scan today, 5:12 PM"
  and the fix times on History. The HTML report keeps UTC.
- **Keyboard.** Every action can be reached with Tab and run with Enter or Space. The tabs and the main buttons have
  access keys, and every control draws its own focus ring on the dark ground. Focus moves into the can't-see panel and
  back out of it, and the window behind is disabled while the panel or a scan covers it.
- **Reference PC.** 0 High, 10 Medium, 28 Info (was 0 / 9 / 26); 5 one-click fixes. All of the change comes from the
  PC, since no scanner changed:
  - The `semgrep-guardian` plugin was installed on 2026-10-17. It adds three Medium findings (`CC-HOOK-PLUGIN` and two
    `ADD-DOWNLOAD-EXEC`) and three Info notes (an MCP server, not fully inspected, binary not inspected).
  - The `ms-python.vscode-python-envs` extension updated to 1.40.0 on 2026-10-15, and its uv installer finding
    (Medium `ADD-KNOWN-INSTALLER`) is gone.
  - The owner applied A2 on 2026-10-10, so `CC-SKIP-DANGER-PROMPT` (Medium) is gone.
  - One Info note from 2026-10-10 is no longer raised. The 2026-10-10 list was not kept, so it cannot be named.

## 23. Agent permission levels (F7, owner-approved 2026-10-19)

The Agents tab now leads with one card per agent found. Each card says how much the agent can do without asking,
on a five-step scale: green "Asks first", yellow "Some freedom", orange "A lot of freedom", red "Full control", and
grey "Can't tell" when the agent keeps its permissions where the scan cannot read them. Grey is never shown as green.
The level is set by the riskiest thing the agent can do. It is always written out on the card, so colour is never
the only signal, and High Contrast swaps every level colour for the system colours.

`Core/Views/AgentLevels.cs` builds the cards from what the scan already read. It reads nothing itself, and every word
on a card is fixed text, a count or the version the scan already sanitised. A card has a level, one sentence of why,
a few chips, an optional note, and the rule id of an existing one-click fix when that fix is what lowers the level.
The only Core change outside the view is `AgentReport.Settings`. For Codex it records the `approval_policy` and
`sandbox_mode` that apply outside any one project, managed config first.

Rules, checked against the docs on 2026-10-19:

- **Claude Code.** No `defaultMode` on 2.1.283 or later means auto mode, which is orange, not red. A classifier
  reviews each action, ask rules still ask and deny rules still block
  (https://code.claude.com/docs/en/permission-modes). `bypassPermissions` is red. So is a skipped bypass warning,
  unless bypass mode is locked off. `acceptEdits` is yellow. `default`, `plan` and `dontAsk` are green unless allow
  rules widen them: a broad allow rule makes the card yellow, and a dangerous one orange. A project file that switches
  prompts off (`CC-MODE-BYPASS-PROJECT`, High) is red, and the card says it comes from a project. Plugins whose hooks
  run commands add to the sentence ("4 plugins also run commands") but don't change the level. "Make it safer"
  appears only for A1 (`CC-MODE-BYPASS`) or A2 (`CC-SKIP-DANGER-PROMPT`). v1 has no fix for auto mode, because
  `disableAutoMode` stays out until the docs agree where it lives (section 22).
- **Codex.** `workspace-write`, or no sandbox setting, is yellow: Codex edits and runs commands inside the project
  without asking (https://learn.chatgpt.com/docs/config-file/config-reference). A `read-only` sandbox is green.
  `danger-full-access` is orange when Codex still asks, and red with `approval_policy = "never"`. Administrator caps
  in requirements.toml bring red down to orange. Project configs raise the level through their findings, and a
  risky profile is a note.
- **VS Code + Copilot.** Yellow by default, because VS Code runs read-only terminal commands on its own
  (https://code.visualstudio.com/docs/agents/run/approvals). Global auto-approve, the old `chat.tools.autoApprove`,
  `chat.permissions.default` set to approve, or a terminal auto-approve entry that matches every command is red, unless
  the `ChatToolsAutoApprove` policy blocks it. Narrower terminal entries, file edits or web fetches without asking are
  orange. The session's permission picker can't be read, and its chip says so.
- **Copilot CLI.** Green. `COPILOT_ALLOW_ALL` is red. A trusted folder that covers a whole drive or the user profile is
  yellow. Launch flags can't be seen.
- **Cursor.** Grey, because its run mode lives in the app (https://cursor.com/docs/agent/security/run-modes). File
  signals raise it: `autoRun` is orange, sandbox `insecure_none` is red, and terminal and MCP allow-list entries are
  red, orange or yellow by their severity. Once a file raises it, the note says the app may allow more.
- **Gemini CLI.** Green. `defaultApprovalMode = "yolo"` is red; `auto_edit` and the old `autoAccept` are yellow. Tools on
  the allow list count by severity. YOLO mode that isn't blocked is a note on the card, not a level.
- **Claude Desktop, Windsurf / Devin, Cline, Roo Code, Continue.** Grey: their approval choices live in the app. Tool
  servers that run their tools without asking make any agent at least yellow.

The window shows a legend and the cards, most freedom first and grey last, with "Not found on this PC: ..." under
them. The per-setting rows from M6e F5 follow under "Every setting, agent by agent", and the Harden card stays at
the bottom. The cards aren't tab stops, as the old rows weren't. Each card has an automation name that reads the
level, why and the chips, and "Make it safer" is a normal button with an access key.

Built with it in F7:

- **Skip this one.** While walking through "Fix N now", the preview offers Skip this one between Cancel and Apply fix.
  It changes nothing and moves on to the next preview. The summary counts skips ("Made 1 of 2 fixes and skipped 1").
  A skipped fix stays on the list. A single fix's preview has no Skip.
- **Plain titles.** Finding and fix titles are in everyday words ("Claude Code can skip its safety warning",
  "Make Claude Code ask first again"). Setting names, environment variables and mode ids stay in the details: rule
  id, location key, evidence and why. A test scans a machine full of risky settings and fails on any title that
  contains a camelCase or SCREAMING_CASE name or "YOLO". MCP keeps its name, because the agents' own settings use it.
  Fix records saved before F7 keep their old titles on History.
- **Cancelled scan.** A cancelled scan, whether the first or a rescan, returns to the start screen with no half result
  left on screen. It already did, and a test now holds it.
- **Reference PC.** Claude Code orange (auto mode by default on 2.1.304; bypass locked off; key files denied; 4
  plugins run commands), VS Code + Copilot yellow, Codex yellow, Copilot CLI green, Claude Desktop grey. Not found:
  Cursor, Gemini CLI, Windsurf / Devin Desktop, Cline, Roo Code, Continue. Findings: 0 High, 9 Medium, 29 Info (was
  0 / 10 / 28). The owner turned off the `semgrep-guardian` plugin from the app at 8:09 PM on 2026-10-19, so its
  Medium `CC-HOOK-PLUGIN` is now an Info `CC-HOOK-DISABLED`. No scanner change moved a count.

F7.1 follow-up (Advisor answers, 2026-10-19):

- **Make it safer is also Harden.** A card shows the button when a one-click fix (A1, A2) would take it out of red, or
  when the hardening profile would add something: bypass mode not locked off, or SSH keys, AWS and .env not all
  denied (`AgentCard.CanHarden`). That holds whatever the card's colour. Harden keeps its own Yes/No with every line
  shown first. With nothing to do there's no button. A Claude Code card that starts in auto mode says "Auto mode is
  your choice in Claude Code's settings; the app can't change it yet" (with the product name), and no button points
  at a fix that doesn't exist. Cards aren't tab stops; the buttons on them are.
- **Every setting, collapsed.** The per-setting rows sit behind a "Show every setting" toggle, collapsed by default.
  The choice lasts for the session, across rescans. It's a ToggleButton bound to Visibility, so there's still no
  Expander in the window.
- **Tool servers.** Users read "tool server" everywhere: titles, why and fix text, config labels, add-on types,
  permission rows, the scan limits and the privacy facts. Rule ids, file names (`.mcp.json`, `mcpServers`), `/mcp`
  steps and the Invariant Labs citations keep their own names. Any item about a tool server says once, under "More
  detail", that tool servers are the agents' MCP servers. Title tests also fail on "MCP".
- **More detail.** `Finding.Background` holds technical background: event names and attack history. It passes through
  `SecretDetector.Redact` like every other field. It shows under "More detail" in the details pane, the HTML report,
  the text report and the JSON (`moreDetail`), and never in the fix preview. The plugin-hook finding now reads
  "Claude Code starts this plugin's command by itself, with your rights. Turn it off if you don't use it." Its event
  and the note about malware that adds hooks to persist are in More detail. Hooks in the user's own settings keep
  the old text.
- **History** stays as recorded.

## 24. Where each agent is installed (F8 step 1, owner-approved 2026-10-19)

Until F8 an agent counted as found when its settings folder existed. On the owner's PC that was wrong for Copilot
CLI: `%USERPROFILE%\.copilot` holds `config.json` and logs, but the program is nowhere on the PC. F8 looks for the
program itself and gives each agent one of three states (`Core/Agents/AgentInstalls.cs`, `InstallState`; not named
`InstallKind`, which Claude Code's install probe already uses):

- **Installed**: the program is in a known install place, on PATH, or running now. The card's first line under the
  name reads "Installed at C:\…\claude.exe · v2.1.304", with a short fact after it where there is one ("Copilot built
  in", "Microsoft Store app", "Found on PATH", "Extension in Cursor").
- **Settings only**: settings were found but no program. The card is grey, its level reads "Not installed", and it
  says "Not installed. Only old settings left at C:\Users\…\.copilot". It has no chips and no fix button, sorts last,
  and is not counted on the Overview's AI agents tile. Its findings stay on the Findings tab, because the settings
  apply again if the program comes back.
- **Not found**: neither. The "Not found on this PC" footer is unchanged.

How it looks, read-only throughout. It checks that files exist, reads version resources and `package.json` files as
data, lists a few folders one level deep, and reads the per-user Store package list from the registry. It never
runs a program, so there is no `--version`. It follows no links and touches no network. The PATH folders (from the
`PATH` variable, at most 64, absolute paths only) are an extra place to look, with existence checks only. Store
app-execution aliases there are links, so the reader skips them. A version comes from the file's version resource,
the npm `package.json`, the Store package name, or a version folder name. When none of them says, the line has no
version.

| Agent | Places looked, in order | Version from | Source |
|---|---|---|---|
| Claude Code | `%USERPROFILE%\.local\bin\claude.exe`; npm `@anthropic-ai/claude-code`; versions folder (the existing `ClaudeInstallationProbe`) | the scan's effective version (§9) | https://code.claude.com/docs/en/setup |
| Claude Desktop | the Store package `Claude_*_pzs8sxrjxfjjc` in `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages` (readable without admin, unlike `C:\Program Files\WindowsApps`), its `PackageRootFolder` `\app\claude.exe`; then the older `%LOCALAPPDATA%\AnthropicClaude\claude.exe` | the package name; `app-x.y.z` folders | https://support.claude.com/en/articles/12622703 (per-user MSIX, package family `Claude`). The publisher id and folder layout come from the owner's PC: inferred |
| Codex | `%LOCALAPPDATA%\OpenAI\Codex\bin\<hash>\codex.exe`; npm `@openai/codex` | version resource (empty on the owner's PC, so no version); `package.json` | https://learn.chatgpt.com/docs/windows/windows-app.md documents the app and `%USERPROFILE%\.codex`, not the bin folder: inferred from the owner's PC |
| VS Code + Copilot | `%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe`; `%ProgramFiles%\Microsoft VS Code\Code.exe` | version resource | https://code.visualstudio.com/docs/setup/windows |
| Copilot CLI | npm `@github/copilot` (`%APPDATA%\npm\copilot.cmd`); WinGet `GitHub.Copilot` under `%LOCALAPPDATA%\Microsoft\WinGet\Packages`, or its link in `WinGet\Links` (seen, never followed) | `package.json`; version resource | https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli |
| Gemini CLI | npm `@google/gemini-cli` | `package.json` | https://github.com/google-gemini/gemini-cli |
| Cursor | `%LOCALAPPDATA%\Programs\cursor\Cursor.exe` | version resource | inferred (the path M2 already uses) |
| Windsurf / Devin Desktop | `%LOCALAPPDATA%\Programs\Windsurf\Windsurf.exe`; the `codeium.codeium` extension | version resource; folder name | inferred |
| Cline, Roo Code, Continue | their extension folders in `.vscode`, `.vscode-insiders`, `.cursor` or `.windsurf` `\extensions` | the folder name (`id-1.2.3[-platform]`) | inferred from marketplace ids (§21) |

PATH names, after the places above: `claude.exe`/`.cmd`, `cursor.cmd`, `code.cmd`, `copilot.exe`/`.cmd`,
`codex.exe`/`.cmd`, `gemini.cmd`/`.exe`, `windsurf.cmd`. Last comes the running-process snapshot, which proves the
program is here even when it lives somewhere unusual.

**Copilot built in.** VS Code 1.116 ships GitHub Copilot Chat as a built-in extension, so "new users no longer need
to install any extension" (https://code.visualstudio.com/updates/v1_116). The card says "Copilot built in" for VS
Code 1.116 or later, and "Copilot extension installed" when a `github.copilot*` folder is in `.vscode\extensions`.
When the version can't be read, it makes no claim.

**Paths in exports.** The window shows the full path, since it never leaves the PC. The saved reports write the new
install path with the user folder as `%USERPROFILE%`: the JSON gets an `installs` array (`agent`, `state`, `path`,
`version`, `detail`), and the text report gets a line for each agent with only old settings left. The older
evidence and finding paths in the reports are unchanged, still full paths, as before F8. That is an open question
for the Advisor: write them the same way, or leave them.

Found on the way: an extension folder for a platform build (`saoudrizwan.claude-dev-3.2.1-win32-x64`) was not
recognised, because the id was cut at the last dash. It is now cut at the first dash followed by a digit.

**Auto mode, checked again (Advisor's question).** The owner's `~/.claude/settings.json` has no
`permissions.defaultMode` and no `disableAutoMode`. It has an `autoMode` block (`environment`, `soft_deny`), which
configures the classifier and does not choose the start mode. The permission-modes page (checked 2026-10-19) says a
terminal session takes its mode from the flag, then `permissions.defaultMode`, then the built-in default, and that
the built-in default for interactive terminal and VS Code sessions is "`auto` with Claude Code v2.1.283 or later",
or `default` when any settings file sets `disableAutoMode`
(https://code.claude.com/docs/en/permission-modes). With v2.1.304, Claude Code therefore starts in auto mode, and
the card stays orange, as §23 had it. The page also notes that `claude -p` and Agent SDK runs start in Manual from
v2.1.302, and that a session falls back to Manual when auto mode isn't available to it. The card describes
interactive sessions.

Reference PC (2026-10-19), from the real window:

| Agent | State | Where | Version | Level |
|---|---|---|---|---|
| Claude Code | Installed | `C:\Users\alice\.local\bin\claude.exe` | 2.1.304 | A lot of freedom |
| VS Code + Copilot | Installed, Copilot built in | `C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe` | 1.142.0 | Some freedom |
| Codex | Installed | `C:\Users\alice\AppData\Local\OpenAI\Codex\bin\2e5e00daee91c61d\codex.exe` | not readable | Some freedom |
| Claude Desktop | Installed, Microsoft Store app | `C:\Program Files\WindowsApps\Claude_2.9939.4.0_x64__pzs8sxrjxfjjc\app\claude.exe` | 2.9939.4.0 | Can't tell |
| Copilot CLI | Settings only | `C:\Users\alice\.copilot` | | Not installed |
| Cursor, Gemini CLI, Windsurf / Devin Desktop, Cline, Roo Code, Continue | Not found | | | |

The Overview's AI agents tile goes from 5 to 4, and the findings are unchanged (0/9/29).

## 25. Clickable tiles, install line up front, plain titles (F8.1, owner request 2026-10-19)

**Tiles are buttons.** Each Overview tile is a real `Button` (`TileButton` in MainWindow.xaml). It takes keyboard
focus with the same accent ring as every other button, has hover and pressed states from the theme brushes (so High
Contrast maps them), an access key in its label (AI ag_ents, Add-o_ns, Lea_ked keys, Fake AI a_pps; none of them
clash with the tabs or the Overview's other buttons), and a "View ›" cue. Its automation name ends with where it
goes. AI agents opens the Agents tab scrolled to its top: the view model raises `AgentsTopRequested` and the window
scrolls. Add-ons opens the Add-ons tab. Leaked keys and Fake AI apps open Findings narrowed to that group's rule
ids, with every level showing. The list says "Only leaked keys" and has a "Show all" link next to it. A new scan
clears the narrowing.

**Install line under the name.** The second line of a card is now where the program is, shortened in the middle to
at most 40 characters so the file name always shows ("C:\Users\…\Microsoft VS Code\Code.exe · v1.142.0 · Copilot
built in"). The tooltip has the full path and the kind of agent ("Command-line agent"), which used to be that line.
An agent with only old settings reads "Only old settings left at …". Under the line, "Open folder" shows the program
(or the settings folder) selected in File Explorer. It reuses the M6c opener (`Native.Shell.ShellLocation`),
which asks the Explorer already running to open the folder and refuses network, device, link and unresolved
paths before any native call. `Process.Start explorer /select` was not used: `System.Diagnostics.Process` is
banned (BannedSymbols.txt, promise 6), and the existing opener does the same job without starting anything. No
Win32 function was added. The Store package path from the registry fallback is not a file path, so it gets no
link.

**Plain titles.** These were missed by F7 and show on the Overview:

| Rule | Was | Now |
|---|---|---|
| CC-HOOK-PLUGIN | Plugin runs a command through a hook | Plugin starts a program on its own (grouped: "4 plugins start programs on their own") |
| ADD-DOWNLOAD-EXEC | Add-on text describes downloading and running code / Add-on script downloads and runs code | Add-on tells the AI to download and run a program / Add-on downloads and runs a program |
| ADD-KNOWN-INSTALLER | Add-on runs a well-known installer from the internet | Add-on installs a program from the internet; why starts "It uses <Vendor>'s official installer. Fine if you expected it." |
| CC-HOOK-DISABLED | Hook present but switched off | A program set to start on its own is switched off |
| CC-HOOK-DOWNLOAD-EXEC | Hook downloads and runs code | Downloads and runs a program on its own |
| CC-HOOK-PROJECT | Project runs commands through hooks | Project starts programs on its own |
| CC-HOOK-HTTP | Hook sends data to a web address | Sends data to a web address on its own |
| CC-HOOK-MANAGED | Administrator hook | Your administrator starts a program on its own |
| CC-HOOK-USER | Your settings run a command through a hook | Your settings start a program on their own (title only; the why is unchanged, per the F7.1 ruling) |
| CC-LOCK-HOOKS | Only administrator hooks can run | Only your administrator's automatic programs can run |

The plugin finding's why is now "Claude Code runs it automatically, with your rights. Turn it off if you don't use
it." The Overview has no why line, so the grouped why in the brief has nowhere to go; the grouped title carries it.
For the installer, the add-on's name is the line under the title, not part of it, so repeats still group as one top
action. On the Add-ons tab the "Hooks" type is now "Automatic programs" ("helper plugin: 1 program that starts on its
own"), and the event names are left to the details. "Show me how" is "See details". The Overview note reads "9 to
check · 29 just for your information, on the Findings tab." The status bar says "Scan finished at 11:07 PM." instead
of repeating the count. "(s)" plurals are gone from the rating summary, the permission rows, the Claude Desktop
approval line and the add-on evidence.

**Kept from coming back.** `PlainWordsTests.Banned()` lists "hook", "text describes", "(s)"/"(es)" and "show me
how". It is checked against every finding and report-item title, the rating summary and every add-on name in a scan
built to raise each of them. It is also checked against the Overview's top actions, row buttons, tile names, note,
status and summary line in the window, and every literal Text, Content, ToolTip and automation name in the three
windows' markup. Rule ids, the why, "More detail" and the evidence are exempt.

## 26. Every folder an agent is set up in (F8 step 2, owner-approved 2026-10-19)

The owner keeps Claude Code projects on D: and E: as well as C:. Until now the app scanned only the user-level
settings, because the window never passed it any project folders. Step 2 finds every folder on the fixed drives that
is set up for an agent, scans each one as a project, and shows the level the agent really has when it is started
there.

**The search** (`Core/Projects/ProjectFinder.cs`). It walks every fixed local drive (`DriveType.Fixed`; network,
removable and optical drives are left out), one thread per drive, read-only:

- A folder is a project when it holds `.claude\settings.json` or `.claude\settings.local.json`, `.mcp.json`,
  `.vscode\settings.json` or `mcp.json`, `.cursor\mcp.json`, `.codex\config.toml`, `.gemini\settings.json`,
  `.roo\mcp.json` or a `.continue` folder. The home folder's `.claude` is the user's own settings, so the home
  folder counts only for its `settings.local.json`.
- Never entered: `Windows`, `Program Files*`, `ProgramData` and the other system folders at a drive's root,
  `$Recycle.Bin`, `System Volume Information`, `node_modules`, `bin`, `obj`, `__pycache__`, `venv`, `site-packages`,
  other users' profiles, the user's `AppData`, every dot-folder (`.git`, `.cache`, the agents' own homes: the
  markers are seen by name in the folder above), and anything on the never-read list.
- No junction or symbolic link is followed. OneDrive folders are reparse points too, and their files can be
  online-only, so opening one can download it (promise 4). The search never goes in, and names each one in a scan
  note ("A OneDrive folder was not searched"). The owner has projects in `OneDrive\Documents` that this leaves out.
- Limits: depth 8 below the drive root, 3 minutes and 5,000,000 files and folders per drive, 2,000 project folders
  in all. Reaching one stops that drive and adds a scan note ("The folder search stopped early on D:\"), so it is
  never silent. The search is cancelled with the scan, and runs off the window's thread. It reports progress at most
  every 250 ms: "Searching D:\… · 42 project folders found".
- The same walk notes agent programs by file name (`claude.exe`, `codex.exe`, `Code.exe`, `Cursor.exe`,
  `Windsurf.exe`, and the `claude`, `codex`, `copilot` and `gemini` npm shims). If the usual places and PATH come up
  empty, the first one found makes the agent installed ("Found by the folder search"). Others are listed as "Also
  found at …".

**Copies.** Folders of the same name holding byte-for-byte the same settings are one setup copied, but only when it
is plain which one is the copy. Its path looks like a backup ("backup", "archive", "snapshot", "rescue", "stale",
"old", "copy", or a folder starting with "_"), or it sits on another drive under the same last two folder names.
Separate projects made from one template, such as the PrepPilot apps, are not copies. A copy is still listed,
marked "Copy of E:\…", because its settings are real if someone opens Claude Code there.

**A folder's real level for Claude Code**, from the docs (checked 2026-10-19):

- Precedence is managed, command line, `.claude/settings.local.json`, `.claude/settings.json`, then
  `~/.claude/settings.json` (https://code.claude.com/docs/en/settings). "Claude Code merges `permissions.allow`
  across scopes."
- "If you set `"auto"` in `.claude/settings.json` or `.claude/settings.local.json`, the value doesn't take effect,
  and Claude Code then uses the built-in default rather than a `defaultMode` from `~/.claude/settings.json`. If you
  set `"bypassPermissions"` in those two files, it doesn't take effect either, and the session starts in Manual
  mode. The other values apply from any settings file." (https://code.claude.com/docs/en/permission-modes)
  `ClaudePosture` already applied this; a folder that asks for bypass mode reads "Asks for bypass mode, but Claude
  Code ignores it here", and is not red. On a version older than 2.1.257, or one we can't read, the old behaviour
  is assumed and it is red. The user's own `disableBypassPermissionsMode` lock applies as before.
- "Rules are evaluated in order: deny, then ask, then allow." "A user-level deny blocks a project-level allow,
  because deny rules from any scope are evaluated before allow rules." "`Bash(*)` is equivalent to `Bash` and
  matches all Bash commands." (https://code.claude.com/docs/en/permissions)
- "On entering auto mode, broad allow rules that grant arbitrary code execution are dropped: Blanket `Bash(*)` or
  `PowerShell(*)` … Narrow rules like `Bash(npm test)` stay in effect. Claude Code restores the dropped rules when
  you leave auto mode." (permission-modes, "How the classifier evaluates actions") So under auto mode a whole-shell
  allow reads "Can run any command without asking once you leave auto mode (you allowed Bash(*))."
- "When you choose "Yes, and don't ask again" … Claude Code saves the rule to `.claude/settings.local.json` at the
  root of the git repository" (permissions). Allows from that file add "You allowed these when Claude asked."

The rules in `AgentLevels.ClaudeFolder`:

- The mode: set by the folder, asked for and ignored, or carried over from the main settings.
- A whole-shell allow (`Bash`, `Bash(*)`, `PowerShell(*)`) in the folder is orange. Any narrower command allow is
  yellow at most, whatever the classifier thinks of the command ("Allows 6 specific commands like npm install").
  A deny for the whole shell anywhere cancels both.
- The main settings' allow rules and an unlocked skipped bypass warning reach every folder.
- The folder's own hooks, plugins, tool servers turned on without asking, extra folders and helper commands each
  add a plain reason. A `.mcp.json` alone "asks before turning them on".
- The level is the highest of all of these. The why names what the folder itself does, after the note about an
  ignored mode, and adds "It starts in auto mode here, as it does everywhere" when the main settings give more.
  With nothing of its own, it reads "Nothing here changes your main settings."
- A rule is shown only by its first one or two plain lower-case command words ("npm install"), or as written for
  the whole-shell forms. That way no token in a command line can reach the card.

Trust is not modelled: allow rules in a shared `settings.json` apply only after the folder is trusted, and the
level assumes it is, since that is when it matters.

**The other agents.** A folder's row is the card's own logic (§23) run over the main settings plus that folder's
findings and tool servers. The card's own level and why now come from the main settings alone, so a project can
raise the card only through its row, which names it. Folders are listed for an agent where it has a finding, a tool
server or (except VS Code, whose `.vscode\settings.json` is in most repositories) its own settings file.

**On the card.** "Set up in N folders", worst first: the path shortened in the middle (full path in the tooltip),
"Open folder", the level pill, one why, and "Copy of …" where it applies. Five show; "Show all N" shows the rest,
for that card until the next scan. The card's colour is the worst real level across the main settings and every
folder. When a folder sets it, the card says so: "Orange because of E:\AI-PROJECTS\ShopFront". A card whose program
is not installed lists its folders as "Not installed, so nothing here applies."

**Findings.** A project folder's findings are on the Findings tab with the folder in the line under the title
(".claude\settings.local.json in E:\AI-PROJECTS\ShopFront"), and in the reports as "Project folder". They get no
one-click fix in this step. The details say "Fixes for project folders come later", and A1/A2 are not offered
there. That also holds back the M6d fix that turned off a project's tool server, which the window could not reach
before, since it scanned no projects. An item whose agents all have only old settings left is marked "(program not
installed)" in the list and in the reports, and kept.

**Exports.** Every path under the user's folder, old and new, is written as `%USERPROFILE%` in the JSON, text and
HTML reports (`Reporting/ExportPaths.cs`, applied to the whole report so no field is missed). The plain,
JSON-escaped and forward-slash forms are replaced only where the folder name ends. Project folders on other drives
stay as they are. The window keeps full paths.

**Measured on the owner's PC** (2026-10-20, warm cache): C: 0.2 s (28,981 files and folders looked at, no project
folders, because its projects are in OneDrive), D: 1.9 s (436,162, 135 folders), E: 0.6 s (142,079, 44 folders).
That is 179 project folders, 166 of them for Claude Code and 10 for VS Code. The drives run side by side, so the
search adds about 2 seconds. The whole scan, with every folder checked, takes 11.4 s in the window. No limit was
reached. The findings grow from 38 to 439 items, because every allow rule, hook and plugin in every folder and copy
is now real and listed.

**Wording.** ADD-KNOWN-INSTALLER now reads "It uses the official installer from <Vendor>. Fine if you expected it."

## 27. Copies folded, severity by folder, OneDrive read safely (F8.2a, Advisor 2026-10-20)

Step 2 was right but too loud to show: 439 items, "Act now" from 133 High, backups named before originals, and
the ShopFront settings five times. F8.2a fixes that.

**Copies fold into the original.** The original of a group of identical folders (same name, byte-identical
settings) is the one whose path does not look like a backup, then the one whose settings changed last (file
metadata, nothing opened), then the first by path. Among those, the one whose path ends most like the copy's wins,
so `D:\…\PrepPilot\app` goes with `E:\AI-PROJECTS\PrepPilot\app`. A copy of a copy points at the original at the end
of the chain, and a folder whose settings differ is never a copy. On the card, a copy is listed under its original
("Also in 4 copies", shown when asked), and the header reads "Set up in 46 folders, plus 122 copies". In the
findings (`RiskEngine.Fold`), a copy's sources leave its item, which names the copies instead. An item found only
in a copy joins the item about the same rule and file in the original, so the ring, the tiles and the rating count
it once. Sources that look like backups are listed last, so the 50-source cap never drops an original.

**Severity follows what a folder allows** (`ClaudeRules.ProjectAllow`). A folder's allow rules make one item per
folder, titled by the folder, with each rule in the details:

- A whole-shell allow (`Bash`, `Bash(*)`, `PowerShell(*)`) is High: "ShopFront lets Claude run any command without
  asking".
- A narrower allow saved by "Yes, and don't ask again" (`settings.local.json`) is Info: "… has commands you allowed
  when Claude asked".
- In the shared `settings.json`, it is Medium only when the command can do anything (an interpreter or a
  downloader), else Info.
- Project hooks and session-start hooks are Medium, since they are the user's own projects. A hook that downloads
  and runs code stays High.
- Every project item for Claude Code says, under More detail, "Applies once you trust this folder in Claude Code."
- CC-MODE-BYPASS-BLOCKED now reads "Claude Code is set never to ask, but bypass mode is locked off", since the
  lock is often the user's own.

**A folder row shows what the folder adds.** The pill is the folder's own level, or "Nothing extra" in neutral when
it adds nothing, so the main auto mode no longer paints every row orange. The why adds "Plus your main auto mode."
only when that gives more. The card's colour still comes from the real level. Rows sort by the level they add,
then originals, then paths that do not look like backups.

**Secrets, as ruled by the Advisor after the list (2026-10-20).** None of the six leaked-key items on the owner's PC
were local dev credentials. The rules:

- A token inside an approved command (a permission rule) is High: "A password or token is saved inside a command
  you approved. Claude Code keeps approved commands in plain text, so anyone or anything that reads this file gets
  the token."
- A secret in a project folder's own file is "Secret key stored in a project file". It is Medium, or High for a
  live production key (Anthropic `sk-ant-`, or a live `sk_` or `rk_` key).
- A test-mode key (`sk_test_`) is Medium. Its name comes from the variable it is assigned to when the pattern's
  own name would be wrong. Clerk and Stripe secret keys share `sk_test_` and `sk_live_`, so `CLERK_SECRET_KEY` reads
  "Clerk secret key (test mode)". The Advisor asked for "Clerk secret key, test mode"; the comma doesn't read well
  inside a sentence, so the app uses parentheses.
- Publishable keys (`pk_test_`, `pk_live_`, and anything assigned to `NEXT_PUBLIC_*`) are public by design and are
  not reported.
- When the user's settings deny `Read(**/.env)`, a secret in a `.env` file adds "Claude Code is blocked from reading
  it, but other tools may not be."
- The detector records only the variable's name and a documented public prefix, never more of the value.

**OneDrive, without downloading anything.** The OneDrive roots are taken from the `OneDrive`, `OneDriveConsumer`
and `OneDriveCommercial` variables, plus any `OneDrive*` folder directly in the profile (a work account may have no
variable). Inside them, a reparse point that is not a link (no symbolic-link or junction target) is OneDrive's own
placeholder, and is read like any file. Links are still never followed, anywhere. The download attributes come with
the listing, so whether something is on the PC is known before anything is opened:

- FILE_ATTRIBUTE_RECALL_ON_OPEN means a folder that downloads when listed.
- FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS means a file that downloads when read.
- FILE_ATTRIBUTE_OFFLINE is treated the same way.
- Source: https://learn.microsoft.com/windows/win32/fileio/file-attribute-constants

A folder or file with any of these is neither listed nor opened (`ReadStatus.NotDownloaded`). A project kept that
way is named in a scan note: "In OneDrive, not downloaded, so not checked." A test sets the offline attribute and
checks that the reader reports it without opening the file. The link check (`LinkTarget`) runs only on entries
already known to be on the PC, and it opens the entry as a reparse point, which does not download it.

**On the owner's PC after F8.2a** (2026-10-20, warm cache):

- Search: C: 0.3 s, now with the 2 OneDrive projects (Ravionix, Testhtml); D: 1.9 s; E: 0.6 s. The whole scan
  takes 9.7 s.
- Findings: 151 items: 5 High, 62 Medium, 84 Info (was 439: 133 High).
- The 5 High are real under the rulings: tokens in approved curl commands (Ravionix snapshots), the bunny.net key
  in approved commands (AppPortal and todoapp), `Bash(*)` in ShopFront and in the older ShopFronts archive, and the
  Anthropic key in Seclum's `.env`. So the rating is still "Act now", and for true reasons.
- Claude Code: 46 folder rows plus 122 copies. VS Code: 1 row plus 9 copies.

## 28. "See all permissions" (F8.3, owner-approved 2026-10-20)

The owner asked: "Is there a way to see all the permissions?" A folder row only had a one-line summary, and the
full rule list was buried under Findings → See details. Now there is one obvious place.

**Where.** A "See all permissions" link sits on every agent card under "Open folder" (the main settings), on every
folder row, and on every copy under "Also in N copies". Each is keyboard reachable, with its own automation name.
The page covers the window, like "What this scan can't see": Back (or Escape) returns, and keyboard focus moves to
Back and comes back where it was. A new scan closes it. No new window type was added.

**What, for Claude Code** (`Core/Views/PermissionPages.cs`). The effective result for that folder, or for the main
settings, built from what the scan already read. It follows the same files and precedence as §26: managed, then
the folder's `settings.local.json`, its `settings.json`, then the user's own. Each line says where it comes from
("from .claude\settings.local.json in this folder", "from this folder's own settings", "from your main settings",
"from managed settings") and has "Open file", which uses the same safe opener as Open folder, file selected.

- **Header:** path, the row's pill and why, "Copy of …" or "Also in N copies", and the trust note "Applies once you
  trust this folder in Claude Code", with the trust state when ~/.claude.json records it.
- **Starting mode:** the mode a session starts in, and where it comes from (a file, or Claude Code's built-in start
  mode). Every other defaultMode found is struck through. A project's bypass or auto reads "Claude Code ignores this
  here"; a weaker file reads "A stronger setting wins". Then the bypass lock, auto mode, and a skipped bypass
  warning (struck with "No effect while bypass mode is locked off" when it is locked).
- **Runs without asking (N):** every allow rule, merged across files and de-duplicated (the strongest file's copy
  is kept). Whole-shell rules come first, then the riskiest by the classifier. A whole-shell rule says "Not used
  while Claude Code is in auto mode; it applies as soon as you leave auto mode" (permission-modes, as in §26), and
  is struck through when a deny for the shell blocks it. Rules that managed policy ignores are struck through too.
- **Always asks:** the ask rules.
- **Blocked:** the deny rules, with "Deny beats allow". When there are none, it says "None".
- **Tool servers:** name, a program on this PC or remote, and what it does: asks before starting (a project's
  .mcp.json), starts without asking (approved by enableAllProjectMcpServers or enabledMcpjsonServers), its tools run
  without asking, or turned off.
- **Plugins turned on here**, then **programs that start on their own**. Each hook's event is in plain words ("When
  a session starts", "Before each tool runs", "When Claude finishes answering"), with its command, which the parser
  already masked, or the host it sends data to.
- **Extra folders** (additionalDirectories), and the commands it runs for its own setup (apiKeyHelper and the
  like) in plain words.
- An empty section is hidden, except where "nothing" means something: Blocked shows "None", and "Runs without
  asking" shows "Nothing: it asks first".

**Other agents** get the same layout from what their scanner knows: what their settings allow (their findings,
riskiest first), the settings we can read (Codex's approval policy and sandbox), tool servers, and "What we can't
see". The last one keeps the card's honest "Can't tell" and the agent's own approval note.

**No secret on the page** (`PermissionText.Mask`). Every line is masked in Core before any view model sees it:

- First, the secret detector's own patterns.
- Then credential shapes the patterns may not know: an Authorization, AccessKey or API-key header value, a bearer
  token, a password in a URL, a NAME=value whose name says token, key, secret, password or auth (six characters
  or more, not just a number, so a `for /f "tokens=5"` loop stays readable), and the value after `--token`,
  `--password`, `--value` and similar flags.
- Every value becomes "••••".
- Plain placeholders ("REPLACE_WITH_…", "your_…", "<…>", "changeme") stay readable.
- A line that held a token, including text the settings parser had already masked, is marked "Contains a saved
  token (hidden)", in words and in its automation name.
- Long rules wrap; nothing is truncated. "Copy" copies the line exactly as shown, so the masked text only.
- A regex timeout hides the whole line rather than let the exception (which carries the input) out.

A test plants a key of every kind the fake generator knows (Anthropic, OpenAI, GitHub, AWS, Slack, Stripe live
and test, npm) as bearer headers, plus an access-key header, a URL password, a NAME=value and a --token argument,
into allow rules, a hook and a helper. It walks every string the page's view models expose: titles, lines,
sources, notes, automation names and tooltip texts. It also runs every Copy. Neither a key nor its last twelve
characters appears anywhere.

**Unchanged:** levels, findings and fixes. The page shows what the scan already found; it adds no rule.

**Seen on the owner's PC while building it.** The owner undid three fixes on the History tab at 10:10 on
2026-10-20: the hardening profile, "Bring back the warning before bypass mode", and turning off semgrep-guardian.
The main settings now have no bypass lock and no deny rules, and skip the bypass warning, so the Claude Code card
reads Full control and the main page shows "Bypass mode: can be turned on" and "Blocked: None". That is the page
reporting the current settings faithfully.

## 29. OpenClaw, LM Studio, JetBrains AI and other AI tools (F8 step 3, owner-approved 2026-10-20)

**OpenClaw** (`Agents/OpenClawScanner.cs`) is a multi-channel AI gateway: people message it on WhatsApp, Telegram
and other apps, and it can run commands on this PC. On the owner's PC it is installed as the npm package
`openclaw` 2026.7.1-2 (`%APPDATA%\npm\openclaw.cmd`).

What is read, from `~/.openclaw` (or `OPENCLAW_STATE_DIR`):

- `openclaw.json` (JSON5; read leniently, and a file the parser can't read is a "can't check" finding).
- The legacy `exec-approvals.json`.
- The scheduled task's own file `%WINDIR%\System32\Tasks\OpenClaw Gateway` (its owner may read it). It is XML read
  as data: no DTD, no external entities, 64 KB at most.
- The Startup folder, and folder names under `extensions\`.

Never read: `credentials\`, `identity\`, `agents\*\sessions` and `agents\*\agent` (transcripts and the per-agent
database), `state\` (the state database), `logs\`, `media\` and the `openclaw.json.bak*` copies. Of the state
database, only whether it exists is checked. Reading the task needs no new API and starts no process: the TaskCache
registry key is "Access is denied" for a standard user, but the task file is the user's own.

Every key used, and where its meaning comes from (checked 2026-10-20):

| Key | Meaning used | Source |
|---|---|---|
| `gateway.bind` | `loopback` (default) is this PC only; `lan` (0.0.0.0), `tailnet`, `auto` and `custom` reach beyond it | https://docs.openclaw.ai/gateway/config-gateway |
| `gateway.auth.mode` | `none \| token \| password \| trusted-proxy`; `none` is "explicit no-auth mode … only for trusted local loopback setups". "Non-loopback binds require gateway auth." | same |
| `gateway.tailscale.mode` | `off \| serve \| funnel`; serve is tailnet only, "funnel (public, requires auth)" | same |
| `tools.profile` | `coding` includes `group:runtime` ("exec, process, code_execution"); `messaging` and `minimal` do not; `full` is unfiltered; unset leaves core tools unfiltered | https://docs.openclaw.ai/gateway/config-tools/tool-policy |
| `tools.deny` | removing `exec`, `bash`, `process`, `code_execution` or `group:runtime` removes command tools | same |
| `tools.exec.mode` | `deny`, `allowlist`, `ask` ("allowlist policy and ask on misses"), `auto` (an automatic reviewer decides misses), `full` (no approval prompts); the preferred setting | https://docs.openclaw.ai/tools/permission-modes |
| `tools.exec.security` / `tools.exec.ask` | legacy pair: security `deny \| allowlist \| full` (default `full` on a gateway host), ask `off \| on-miss \| always` (default `off`); "approvals can only tighten config-derived security/ask, never loosen them" | https://docs.openclaw.ai/tools/exec-approvals |
| `exec-approvals.json`, `state\openclaw.sqlite` | the JSON is legacy; current approvals live in the state database | same |
| `channels.<provider>.dmPolicy` | `pairing` (default), `allowlist`, `open` ("Allow all inbound DMs"), `disabled` | https://docs.openclaw.ai/gateway/config-channels/shared-policies |
| `channels.<provider>.groupPolicy`, `channels.defaults.groupPolicy` | `allowlist` (default), `open` ("Bypass group allowlists (mention-gating still applies)"), `disabled` | same |
| `channels.<provider>.enabled` | a channel starts when its section exists, unless `enabled: false` | https://docs.openclaw.ai/gateway/config-channels |
| `allowFrom`, `groups` | counted only, never shown (they hold phone numbers and group ids) | same |
| `agents.defaults.workspace` | the folder the agent works in, shown as "Works in …" | https://docs.openclaw.ai/gateway/config-agents |
| `plugins.allow` | counted | https://docs.openclaw.ai/gateway/config-extensions |
| Scheduled task "OpenClaw Gateway" | `openclaw gateway install` creates it, with boot and logon triggers, launching `gateway.cmd` through `gateway.vbs`; a Startup-folder entry is the fallback | https://docs.openclaw.ai/platforms/windows |
| State folder | `~/.openclaw`, moved by `OPENCLAW_STATE_DIR`; config, credentials and sessions live there; the workspace is separate | https://docs.openclaw.ai/help/faq/where-things-live-on-disk |

**Levels** (the Advisor's rules, on the documented meanings):

- **Red:** anyone can message it (an `open` DM or group policy on an enabled channel) while it has command tools
  that are not denied; or its gateway is reachable beyond this PC without sign-in; or it runs any command without
  asking (`full`).
- **Orange:** command tools with an approved list (allowlist, ask, auto) and only approved senders.
- **Yellow:** no command tools; it can only chat.

The why names who and what, for example: "Anyone in the WhatsApp groups it's in can message it (2 groups set up).
It can run commands from an approved list without asking, and asks you for others."

**Findings:**

- OPENCLAW-CHANNEL-OPEN: High when it has command tools, else Medium.
- OPENCLAW-GATEWAY-EXPOSED: High without auth or with Funnel, else Medium.
- OPENCLAW-EXEC-FULL: High.
- OPENCLAW-AUTOSTART: Info.
- OPENCLAW-EXEC-APPROVALS-DB: Info; some approvals are kept in a database that is never opened.

No fixes in this step.

**Tokens:** a channel's `botToken` and the gateway token live in `openclaw.json` by design. A secret found there is
Info, "A sign-in token is stored in the app's own settings", and never a leaked key. Its value is never shown, and
the same token found anywhere else is reported as usual.

**On the owner's PC:** OpenClaw is **Full control**.

- WhatsApp's group policy is `open` with 2 groups set up (direct messages turned off). Telegram allows 1 approved
  sender.
- The tool profile is `coding`, with exec `allowlist` and `on-miss`.
- The gateway is loopback with a token and Tailscale off.
- The scheduled task starts it when you sign in.
- The gateway token is reported as Info.

**LM Studio** (`Agents/LmStudioScanner.cs`): installed at `%LOCALAPPDATA%\Programs\LM Studio`, version from the
program. Its tool servers are in `~/.lmstudio/mcp.json`, in Cursor's notation (https://lmstudio.ai/docs/app/mcp),
read with the existing tool server reader. Whether it asks before a tool runs is in `~/.lmstudio/settings.json`:
`chat.neverAskForToolConfirmation` and `chat.skipToolConfirmationPatterns`. These two are not documented, so the
finding from them is marked inferred. Levels:

- no tool servers: Asks first ("It has no tool servers, so it can only chat")
- never asks: Full control
- skip patterns: Some freedom
- otherwise: Asks first

Conversations, models and credentials in `~/.lmstudio`, and the app data in `%APPDATA%\LM Studio`, are on the
never-read list. On the owner's PC it has no tool servers, so it is **Asks first**.

**JetBrains AI** (`Agents/LmStudioScanner.cs`, `JetBrainsScanner`): the IDEs come from `%APPDATA%\JetBrains\<Product><year>.<n>`
(names only), `%ProgramFiles%\JetBrains` and the Toolbox `apps` folder. AI Assistant is the `ml-llm` plugin folder
and Junie a `junie` plugin folder, either added by the user (the config folder's `plugins`) or bundled (the install's
`plugins`); those folder names are inferred. Junie's tool servers are in `~/.junie/mcp/mcp.json` and a project's
`.junie/mcp/mcp.json` (https://junie.jetbrains.com/docs/junie-cli-mcp-configuration.html). The IDE keeps its AI
approval settings inside itself, so the level is honestly "Can't tell". On the owner's PC: PyCharm 2025.3.1.1, with
no AI Assistant or Junie; the bundled MCP server plugin is noted only.

**Other AI tools, found but not checked yet** (`Agents/OtherAiTools.cs`). These are existence checks only, of
install markers, Store package names and editor extension folders. Found tools are listed by name and path in a
small section on the Agents tab; the rest join the "Not found on this PC" line. The markers come from each
vendor's install documentation where it names a path; the others are inferred and listed as such:

- Ollama: `%LOCALAPPDATA%\Programs\Ollama` (https://docs.ollama.com/windows).
- Aider: a uv/pipx tool in `~/.local/bin` (https://aider.chat/docs/install.html, inferred path).
- opencode: npm `opencode-ai` (https://opencode.ai/docs).
- Qwen Code: npm `@qwen-code/qwen-code` (https://github.com/QwenLM/qwen-code).
- Amp: npm `@sourcegraph/amp` (https://ampcode.com/manual).
- Tabnine: its VS Code extension (marketplace id).
- Amazon Q: its VS Code extension (marketplace id) and `~/.aws/amazonq`.
- Docker Desktop and its Ask Gordon AI: `%ProgramFiles%\Docker\Docker` (https://docs.docker.com/desktop/setup/install/windows-install/).
- Inferred from default installer locations: ChatGPT desktop and Microsoft Copilot (Store packages), Perplexity,
  Goose, Kiro, Zed, Crush and Warp.

On the owner's PC this finds Docker Desktop.

The saved reports carry the same data with `%USERPROFILE%` paths (§26), with "otherAiTools" in the JSON. The "See
all permissions" page works for all three new agents, with their settings in plain words ("Who can message it",
"Commands", "Gateway listens on").

## 30. Agents list first, details on a click (F8.5, owner request 2026-10-20)

The owner's words: "In the Agents tab show only all agents first, with [the card header], then when I click them
show the other details." Claude Code's folder list was long enough to push every other agent off the screen.

**The list.** The Agents tab now shows one compact card per agent, riskiest first. Each card has the badge, name,
install line and Open folder; the level in words with its meter; the why; the chips; the note; Make it safer where
a fix exists; a summary such as "Set up in 48 folders · 2 with a lot of freedom"; and a "Details ›" cue. The legend,
the "Not found" line and "Other AI tools found, not checked yet" stay under the cards. Folder rows, copies and every
setting are no longer on this view.

**The card is one button.** Click, Enter or Space opens the agent's details. The buttons inside it keep their own
action and don't open the details. Its accessible name is "<agent>, <level>, <why>. Open details", and the longer
card text is its help text.

**The details** sit over the window like "See all permissions" does, with Back and Escape. They hold:

- the header again, plus "See all permissions" for the main settings;
- "Set up in N folders, plus M copies", with the same rows as before (See all permissions, Open folder, the pill,
  Also in N copies, Show all);
- this agent's "Every setting" rows, and Harden for Claude Code;
- its five most serious findings, each linking to the finding, and "Show them all on the Findings tab", which narrows
  the Findings tab to that agent ("Only Claude Code").

"See all permissions" opens over the details, so its Back returns to them. Back from the details puts focus on the
same card. The AI agents tile, a top action about a setting (which now opens that agent's details), a finding's
link and a new scan each close the details. Nothing here reads anything new or changes a setting.

On this PC, at 1224×741, three and a half of the eight cards fit on one screen. The chips and the note are what make
a card tall; the details keep everything else.

## 31. Fixes for project folders: removing risky entries (F9, owner request 2026-10-20)

The owner's words: "Can we do this: remove risky lines from project folders." Until now a project item said
"Fixes for project folders come later." Every project item now gets the fixes the planner has, through the same
preview, journal and undo as before, and the writer's guarantees are unchanged: hash match, strict JSON, no links,
temp file plus File.Replace, and a refusal when the file is in use or read-only.

**What can be removed** (`Fix/FixPlanner.Removals.cs`). Each removal cuts one list entry by its pointer:

- `CC-RULE-ALLOW-PROJECT`: a rule that allows every command (`Bash`, `Bash(*)`, `Bash(:*)`, `PowerShell`,
  `PowerShell(*)`). When a folder has none, a rule that allows every website (`WebFetch`, `WebFetch(*)`) is offered
  instead; it is the folder's lower item. Narrower rules get no button.
- `SEC-*` found in a permission rule: the approved command that holds a token, in every rule of that file that holds it.
- `CC-HOOK-PROJECT`, `CC-HOOK-SESSIONSTART-PROJECT` and `CC-HOOK-DOWNLOAD-EXEC` in a project file: the hook, or its
  whole group when it is the group's only hook.
- Project plugins and project tool servers keep the F2 fixes (`CC-PLUGIN-ENABLED-PROJECT`, `CC-MCP-PROJECT`,
  `CC-MCP-PROJECT-AUTO`); only the window's "no project fixes yet" gate was lifted.

**The cut** (`JsonInserter.RemoveItem`). An entry takes the comma and spacing that belong to it, so the rest of the
file keeps its own style. A later entry takes the comma before it, the first of several takes the comma after it,
and the only one takes everything between the brackets. The cut bytes and their offset are what undo needs. Undo
puts them back, last cut first, only into the file exactly as the fix left it (its hash). The plan never holds an
entry's text. It holds the pointer and a masked display; the file's hash says the entry at that pointer is the one
the scan saw.

**Tokens (the Advisor's ruling: no DPAPI).** A removal that cuts a token can't be undone. The journal record keeps
only the masked text, the file, the pointer, the two hashes and `"undoable": false`, never the cut bytes in any
form. A DPAPI CurrentUser blob would be readable by any program running as the user, which is exactly the threat,
and it would keep a recoverable copy in every backup of %LOCALAPPDATA%. Undo would also restore a token the user
should be changing, and a mis-click costs little: Claude Code asks again the next time the command runs.

- The preview: "This can't be undone. Claude Code will simply ask you again the next time this command runs. The
  token is still valid. Change it on <service> too, because it was saved in plain text and may be in backups." The
  button says "Remove it".
- After it is applied, the status line repeats the token note. History shows the row with "Can't be undone" instead
  of Undo.
- The service is named from the command's web address: the registrable name ("api.bunny.net" gives "bunny.net"), or
  the whole name of an app on a shared host ("myapp.vercel.app"). With no address it says "the service it belongs to".
- Belt and braces: a hook or rule that holds a token the item is not about is also treated as a token removal. The
  writer refuses an undoable removal whose cut bytes look like a key.

**Shared files.** A project's shared `.claude\settings.json` (often in git) can now lose an entry, never gain or
swap one. The preview adds: "This file may be shared with others through git; removing it changes it for them too."
`.env` files are never touched; their findings keep the advice text.

**Copies.** The fix targets the original folder. Each copy that holds the same entry (and, for a token, every other
file it was found in) is its own plan. The preview offers them behind "Also remove it from N copies", unticked, with
the paths listed. Each one applied is its own History record and is undone on its own.

**Where.** The button is on the finding (Findings tab), on the finding's row in the agent's details, and on See all
permissions next to the entry ("Remove this rule…"). "Fix N now" takes a project folder's fix only for a High item
(a whole-shell rule, a saved token), each one skippable.

**After a fix** to a project file, the settings are read again, reusing the last folder search (no drive walk), so
the folder's level and pill update. The fix's own message stays on the status line.

**Also in this step.** A grouped Overview item names its most serious place first (the Advisor's note after F8.2a).

On this PC the fixes offered are listed in the F9 report. Nothing on the owner's PC was changed by the checks: the
screenshot pass renders each preview and answers Cancel, and the History screenshot comes from a throwaway folder.

## 32. Watch mode (F10, owner-approved 2026-10-20)

The owner's words: when the user allows all permissions, a notification should say it is now in full mode. Until
now AI Guard ran only while its window was open.

**What it watches** (`Core/Watch/WatchTargets`). The files the last scan read for agent permissions: user and
project Claude Code settings, `.mcp.json`, the other agents' files. Also the folders that hold them or could gain one:
a project folder, its `.claude` folder, and the user's `.claude` folder. Never a whole drive: a new project folder is
watched from the next full scan, and the list is rebuilt after every scan. Up to 1,500 folders; the panel says how
many more were left out. A FileSystemWatcher per folder, not recursive, and only for the file names that matter there
(the files the scan read, plus the names a settings file appears under). An agent editing code all day causes no
checks.

**A check** (`Desktop/Watch/WatchService`). After two quiet seconds (`ChangeDebouncer`), AI Guard reads again only
the changed project folders' settings and the user-level ones (`MachineScanRequest.SettingsOnly`: no add-on content,
no fake-app check, no plain-file sweep, no drive search). It compares with what it had (`RiskSnapshot`):

- each agent's level from its main settings;
- each folder's own level;
- the watched risks: a saved token in an approved command, a rule that allows every command, bypass mode
  (`CC-MODE-BYPASS`), its skipped warning (`CC-SKIP-DANGER-PROMPT`), and OpenClaw's open channel, exposed gateway or
  full exec.

A partial check keeps everything it did not read, so nothing looks new or gone because it was not looked at
(`RiskSnapshot.Merge`).

**Alerts** (`WatchAlert`). Only risk going up is news; going down just updates what Watch compares with. One check is
one alert: a save that raised three things is titled by the most serious, with "Also: …". Nothing is said while Watch
is paused or off, or about a thing the user muted ("Don't tell me about this again", in the window). Every text is the
scan's masked text, masked again and capped. Titles read "Claude Code is now in Full control", "Claude Code now has a
lot of freedom in ShopFront", or the finding's own title.

**Buttons.** "See details", and "Make it safer" or "Remove" plus "Keep" where a fix exists. They only open the window:
it re-reads the settings and opens the finding, the agent's details or the fix's usual preview. Nothing is applied
from a notification.

**Launches** (`Core/Watch/LaunchFlags`, `LaunchTracker`, `Native/CommandLineLaunchReader`). Every 5 s a Toolhelp list
(names and parents only; no process is opened for it) is compared with the last one. Agents already running when
Watch starts are not reported, and the panel says so. A new process is read only when it is an agent's own program
(claude.exe, codex.exe, copilot.exe), or node.exe whose parent is a shell, terminal host or editor. It must also be in
this user's own Windows session: `ProcessIdToSessionId`, the ownership check the Advisor chose (an unelevated user
cannot open other users' processes anyway).

The command line comes from `NtQueryInformationProcess` with **ProcessCommandLineInformation (60), an information
class Microsoft does not document**, on the PROCESS_QUERY_LIMITED_INFORMATION handle, which is closed at once. No
process memory is read. (F12 adds one scoped exception on the same handle, for agents only: whether the token is
elevated. Section 34 sets its limits.) The text is matched in place:

- first, whether it is an agent at all (the program, or the npm packages `@anthropic-ai/claude-code`,
  `@openai/codex`, `@google/gemini-cli`, `@github/copilot`);
- if not, the buffer is zeroed and dropped unread;
- for an agent, only known flags and documented values are picked out, returned as the class's own constants.

Nothing from the buffer becomes a string, and the buffer is zeroed on every path. Any failure is "not checked", and
the panel says "Couldn't read how <agent> was started".

| Agent | Flags read (level) | Source, checked 2026-10-20 |
|---|---|---|
| Claude Code | `--dangerously-skip-permissions`, `--permission-mode bypassPermissions` (Full); `--permission-mode auto`, `--allow-dangerously-skip-permissions` (A lot); `--permission-mode acceptEdits` (Some) | https://code.claude.com/docs/en/cli-reference |
| Codex | `--dangerously-bypass-approvals-and-sandbox` / `--yolo`, `--sandbox danger-full-access` with `--ask-for-approval never` (Full); `danger-full-access` alone or `-a never` (A lot) | https://learn.chatgpt.com/docs/developer-commands?surface=cli |
| Gemini CLI | `--yolo` / `-y` (deprecated, still accepted), `--approval-mode yolo` (Full); `--approval-mode auto_edit` (Some) | https://geminicli.com/docs/cli/cli-reference |
| Copilot CLI | `--allow-all-tools`, `--allow-all` / `--yolo` (Full); `--allow-all-paths` (A lot) | https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools |

Codex's `--full-auto` is not in the current Codex reference, so it is not read.

**In the app.**

- A notification-area icon (WinForms NotifyIcon, in `TrayIcon.cs` only, tested). Its menu has Open, Scan now, Pause
  watching for 1 hour, Watch on/off and Quit.
- With Watch on, closing the window keeps AI Guard there, explained once.
- Windows notifications with buttons in the installed app: the package identity, Windows 10 1809 or later, and the
  click handled in-process only (no COM activator). Elsewhere a balloon.
- "Start with Windows" is the MSIX StartupTask `AIGuardWatch`, declared off. Only the user turns it on, in the panel
  or in Windows' Startup apps page. Started by it at sign-in, AI Guard starts in the notification area and scans
  quietly. There is no Run key.
- The Watch panel shows the switch, the pause, the alerts with their buttons, the muted list with "Tell me again",
  and what Watch can't see: "Yes, this time only" approvals, Shift+Tab mode switches inside a running session,
  agents started before Watch was on, folders found only by the next full scan, and agents whose start-up couldn't
  be read.
- Watch's choices are kept in `%LOCALAPPDATA%\RavionixAIGuard\watch-settings.json` (privacy facts list it).

**Platform.** The desktop TFM is `net10.0-windows10.0.22000.0`, still supporting Windows 10 2004 (19041). Every
newer API checks the Windows version first. The two test projects moved with it. The Windows SDK projection ships
two assemblies, listed in THIRD-PARTY-NOTICES.

**Cost on the owner's PC** (idle, Watch on over a real scan): see the F10 report.

**Also in this step (the Advisor, on F9).** The "Likely: …" note moved from the plain why to More detail, in the
window and the HTML report. In a removal's preview, "It appears in N places" became the entries in this file and the
files listed under the checkbox.

## 33. Protecting AI Guard itself (F11, owner-approved 2026-10-20)

**The threat.** An AI agent running as the same Windows user can press AI Guard's buttons (UI Automation, computer
use), edit its files in %LOCALAPPDATA%, or close it.

**Windows Hello for less safe actions** (`Desktop/Protection/UserCheck.cs`, `WatchViewModel.GateAsync`). Before
anything that makes AI Guard less watchful or a fix undone, the user confirms it's them:

- undo of a fix;
- Keep on an alert;
- Watch off, or a pause;
- Quit from the tray while Watch is on;
- Start with Windows off;
- "Don't tell me about this again";
- accepting changed records (Review).

Safer actions never ask: a fix, Make it safer, Remove, a scan, Watch on, Resume, Start with Windows on, Tell me again.

- A desktop app asks through `UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, message)`, with
  the window's handle (Windows build 22000 or later; the plain `UserConsentVerifier.RequestVerificationAsync` is not
  for desktop apps). https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync,
  https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier
- When Hello is not available (older Windows, DeviceNotPresent, NotConfiguredForUser): **a typed confirmation**
  (type CONFIRM) in the app's own dialog, with "Set up Windows Hello for stronger protection". The Windows credential
  prompt (`CredUIPromptForWindowsCredentials`) would be a new native function, a design change, so it is not used.
  The typed word stops a stray click, not an AI driving the screen: a UI-automation agent can type it too. F11.1 (the
  Advisor): the dialog and the Protection panel say so plainly ("Typing a word stops mistakes, not other programs. Only
  Windows Hello stops an AI from confirming for you."), with the Hello setup path (Settings → Accounts → Sign-in
  options) beside it in large text. It is text, not a link: opening Settings would mean starting a process.
- A "no", a cancel or a failure changes nothing and is listed on History as "Blocked: not confirmed". Every prompt
  text is masked before any check sees it.

**Tamper alerts: detection, not prevention** (`Desktop/Protection/Integrity.cs`).

- A 32-byte key in `integrity.key`, protected with DPAPI for this Windows user. The Advisor accepted DPAPI here: it
  detects casual or automated edits, and there is no secret behind it.
- An HMAC-SHA256 `.sig` beside `fixes.json` (the whole file, and each undo record on its own),
  `watch-settings.json` and `heartbeat.json`.
- The first run with F11 trusts what is there once and signs it.
- **Undo list changed outside the app:** a banner says "AI Guard's records were changed outside the app at <time>".
  Undo is off for the changed or unsigned records, and no fix is made until the user reviews. Reviewing asks Windows
  Hello, re-signs, and keeps those records without Undo. A deleted or unreadable signature counts as a change.
- **Watch choices changed outside the app:** the same banner, and their pause and "don't tell me again" list are not
  used.
- **Heartbeat:** written every minute while AI Guard runs: whether Watch was on, when it was last alive, whether it
  stopped cleanly (the user's Quit, Watch off, Windows signing out). If Watch was on and AI Guard stopped without
  that, the next start says "Watch mode was stopped at <time> without you closing it" and offers a scan.
- **Start with Windows:** if the StartupTask's state differs from what the user set in AI Guard, a note says it was
  changed outside AI Guard (Windows' own Settings is a legitimate place to do that, and the note says so).

**The honest limit, in the Protection panel.** Code running as the same user can read the DPAPI key, rewrite a file
and its signature, or end the process. AI Guard notices; it cannot prevent. Real antivirus self-protection uses an
ELAM driver and an Antimalware Protected Process Light (PPL), which requires membership of the Microsoft Virus
Initiative (MVI). That is out of scope for v1. What AI Guard does is the user-mode equivalent of Kaspersky's
"Password Protection" (with Windows Hello instead of a password), plus detection. The strong answer is a separate,
standard Windows account for AI agents; the panel explains it and changes nothing in Windows itself. A packaged
Windows service for Watch would survive a same-user kill but needs an admin install: a possible later step, not
built.

**Files** (privacy facts list them): `integrity.key`, the `.sig` files and `heartbeat.json` in
%LOCALAPPDATA%\RavionixAIGuard. No scan data is in any of them.

## 34. Your Windows account (F12, owner-approved 2026-10-21)

**Why.** Agent permissions decide when an AI asks; the Windows account decides what a command can do once it runs.
An agent running as an administrator, or in an account that can change every drive, has more reach than its
settings suggest. The card sits first on the Agents tab (`Core/Account/WindowsAccount.cs`, `AccountRules.Card`).

**What is read** (all read-only, `Native/WindowsAccountProbe.cs`):

- Administrator: the user's own token holds S-1-5-32-544, as a group (elevated) or a deny-only SID (UAC-filtered).
- UAC, from `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`: `EnableLUA`,
  `ConsentPromptBehaviorAdmin` (0 elevate without prompting, 1 credentials on the secure desktop, 2 consent on the
  secure desktop, i.e. "Always notify", 3 credentials, 4 consent, 5 the default for non-Windows programs) and
  `PromptOnSecureDesktop`.
  https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
  Strict means on, 1 or 2, and the secure desktop.
- Administrator Protection: `TypeOfAdminApprovalMode` = 2 under the same key. Microsoft has not documented that value
  yet; it comes from third-party write-ups (https://patchmypc.com/blog/administrator-protection-windows-11-25h2/), so
  the page marks it **inferred**. It counts as strict.
- RUNASADMIN: value names under `Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers` (HKCU and HKLM)
  whose data has the `RUNASADMIN` word, kept only for agents, shells, terminals and editors (`AccountRules.AgentPrograms`).
  `IPolicyRegistry.ValueNames` is new for this and lists names only, capped at 2,000.
- Folders open to every account: each fixed drive's root and each top-level folder on the Windows drive except
  Windows, Program Files (both), ProgramData, Users and Windows' own hidden-system folders. Only the folder's own
  access rules (`DirectorySecurity`, explicit and inherited, not inherit-only), looking for Authenticated Users, Users
  or Everyone allowed write, modify or full control. Reparse points are skipped; contents are never listed; at most
  300 folders; a folder whose rules can't be read is said on the card, not a crash.
- Agents running as administrator: the scan's process snapshot through the F10 launch reader (same rules: only
  processes `LaunchFlags.Worth` reading, only in this user's session), then the elevation query below.

**The scoped exception to F10's handle rule (Advisor, 2026-10-21).** Section 32 said nothing else is asked on the
limited handle. F12 adds exactly two functions, `OpenProcessToken` and `GetTokenInformation`, under these limits:

- only after the command line has shown the process is an agent (`CommandLineLaunchReader.ReadOpen`, then
  `ElevationOf`);
- `OpenProcessToken` with `TOKEN_QUERY` alone, on the same PROCESS_QUERY_LIMITED_INFORMATION handle;
- `GetTokenInformation` with `TokenElevation` alone, into one 4-byte value;
- the token closed in a `finally` block; the result is one value (elevated, not elevated, probably elevated, unknown).

If `OpenProcessToken` is denied (ERROR_ACCESS_DENIED), that is how an elevated process looks from a non-elevated app,
so the result is "probably running as administrator" and the finding is marked inferred.
https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocesstoken,
https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation.
`NativeSurfaceTests` lists the two functions with this note and checks the one call site: TOKEN_QUERY only,
TokenElevation only, closed in `finally`.

**Levels.** Red: an agent runs as administrator now, or has RUNASADMIN. Orange: an administrator whose UAC is off or
below "Always notify". Yellow: an administrator with strict UAC or Administrator Protection. Green: a standard
account. Grey: the account type couldn't be read. Open folders are a note and their own rows ("Open to every
account"), never the level.

**Findings.** ACCOUNT-AGENT-ELEVATED (High; inferred when the token was unreadable), ACCOUNT-RUNASADMIN (High),
ACCOUNT-UAC-WEAK (Medium), ACCOUNT-ADMIN (Info), ACCOUNT-FOLDER-OPEN (Medium, one per folder, "Any account on this
PC, including a separate AI account, can change files here."). Each has a guided fix (kind `account`).

**No automatic fixes.** "How to" on the card (`Core/Account/AccountPages.cs`) mirrors the owner's guide to running
agents in their own standard account: what was found, then the steps (restore point and saved drive ACLs, create the
account and an AI-Agents group, a Deny rule on each open folder found, Allow on chosen projects, tools in the new
account, day-to-day use, checks, UAC and Administrator Protection, what it doesn't protect). Every command is shown
with its undo, to copy; AI Guard runs none of them and never changes an account, a permission or UAC. Each open
folder has its own page with its Deny command. Copy copies the line as shown (masked, like every page line).

**F12.1 (Advisor rulings, 2026-10-21).** The open-folder findings are one Overview item ("14 folders any account
can change") that opens the account card; each stays a finding of its own. A top-level folder that is a junction or
symbolic link is not followed: `DirectoryInfo.LinkTarget` reads where it points from the link itself, and the card
says "C:\AI-PROJECTS is a link to E:\AI-PROJECTS (checked there)" when that drive is checked on its own. The How to
page adds that new top-level folders on the Windows drive inherit "every account can change" from its root by
default, so the Deny step applies to each new one. A drive root's create-folders grant (AppendData) alone is
Windows' normal behaviour and not a finding.

**Watch.** An agent started as administrator raises an alert ("Claude Code was started as administrator", full
control), keyed `elevated|<agent>` so "Don't tell me about this again" covers it.

## 35. Keys agents can read outside settings files (F13, owner-approved 2026-10-21)

**Why.** An agent can open any file the user can unless a deny rule stops it, and real keys were already found on
this PC. `Core/Secrets/ReadableSecrets.cs` looks where developer tools keep sign-ins. Every read goes through
`SafeFileReader` (never-read list, size caps, no links); nothing is written. Each finding is one file: the kind of
secret and how many, never a value (`Location.Key` is "2 secret keys", "1 token (anthropic, github)").

**Where it looks, and what counts as a live token** (paths checked against the vendors' docs or source, 2026-10-21):

| Rule | Path(s) on Windows | Live token | Kept elsewhere (Info) | Source |
|---|---|---|---|---|
| SEC-HISTORY-POWERSHELL | %APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\*_history.txt (one per host) | the secret detector, line by line, first 32 MB | | https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline |
| SEC-HISTORY-BASH / -ZSH | ~/.bash_history, ~/.zsh_history | as above | | |
| SEC-CREDFILE-GIT | ~/.git-credentials, ~/.config/git/credentials | `scheme://user:password@host` | | https://git-scm.com/docs/git-credential-store |
| SEC-CREDFILE-NPM | ~/.npmrc | `_authToken`, `_auth`, `_password` (not a `${VAR}`) | | https://docs.npmjs.com/cli/v11/configuring-npm/npmrc |
| SEC-CREDFILE-YARN | ~/.yarnrc.yml | `npmAuthToken`, `npmAuthIdent` (not a `${VAR}`) | | https://yarnpkg.com/configuration/yarnrc |
| SEC-CREDFILE-NETRC | ~/_netrc, ~/.netrc | `password` | | https://everything.curl.dev/usingcurl/netrc.html |
| SEC-CREDFILE-PYPI | ~/.pypirc | `password` | | https://packaging.python.org/en/latest/specifications/pypirc/ |
| SEC-CREDFILE-AWS | ~/.aws/credentials | `aws_secret_access_key`, `aws_session_token` | | https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html |
| SEC-CREDFILE-DOCKER | ~/.docker/config.json | `auths.<host>.auth` or `identitytoken` | `credsStore`, `credHelpers` | https://docs.docker.com/reference/cli/docker/login/ |
| SEC-CREDFILE-GH | %APPDATA%\GitHub CLI\hosts.yml, ~/.config/gh/hosts.yml | `oauth_token` (--insecure-storage, or a failed keyring write) | no `oauth_token`: Windows Credential Manager | https://cli.github.com/manual/gh_auth_login, https://github.com/cli/cli/blob/trunk/internal/config/config.go |
| SEC-CREDFILE-KUBE | ~/.kube/config | `token`, `client-key-data`, `password` | `exec` plugins hold none | https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/ |
| SEC-CREDFILE-WRANGLER | ~/.wrangler\config\default.toml (legacy), %APPDATA%\xdg.config\.wrangler\config\default.toml | `oauth_token`, `refresh_token`, `api_token` | `default.enc` (--use-keyring) | https://github.com/cloudflare/workers-sdk/blob/main/packages/workers-utils/src/global-wrangler-config-path.ts |
| SEC-CREDFILE-VERCEL | %APPDATA%\xdg.data\com.vercel.cli\auth.json, %APPDATA%\xdg.data\now\auth.json, ~/.now/auth.json | `token` | | https://github.com/vercel/vercel/blob/main/packages/cli-config/src/paths.ts |
| SEC-CREDFILE-AZURE | ~/.azure | `msal_token_cache.json`, `service_principal_entries.json`, `accessTokens.json` (name only) | the `.bin` files: DPAPI | https://learn.microsoft.com/en-us/cli/azure/msal-based-azure-cli |
| SEC-CREDFILE-GCLOUD | %APPDATA%\gcloud | `credentials.db`, `access_tokens.db`, `application_default_credentials.json` (name only) | | https://docs.cloud.google.com/sdk/docs/configurations |
| SEC-SSH-NOPASS | ~/.ssh (not .pub, known_hosts, authorized_keys, config) | see below | | https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key |

Wrangler's field names and gcloud's `.db` files come from their source, not their docs, so they are the least sure.
PSReadLine already skips lines with words like "password" or "token", but not a bare key, and Windows PowerShell 5.1
ships an older PSReadLine, so the history check still finds real keys.

**SSH keys.** Only the first 200 bytes are read; the buffer (and the decoded bytes) are cleared before they are let
go. PEM: `BEGIN ENCRYPTED PRIVATE KEY` or `Proc-Type: 4,ENCRYPTED` means a passphrase; `BEGIN PRIVATE KEY` or an RSA,
DSA or EC key without it means none. OpenSSH: after the `openssh-key-v1` magic come the cipher and KDF names; "none"
and "none" mean no passphrase. PuTTY: `Encryption: none`. Anything else is "can't tell" and not reported. The
finding names the file only.

**Who can read it.** Claude Code's deny rules from managed and user settings are matched against the file
(`Secrets/ClaudeReadRules.cs`): gitignore globs, `~/` from home, `//` from the root, paths in POSIX form on Windows
(https://code.claude.com/docs/en/permissions). Rules relative to a project or the current folder are not counted, so
"blocked" is never a guess. The finding says "Claude Code is blocked from reading it (Read(~/.aws/**)). Codex can
read it." or "Codex and Cursor can read it. No deny rule stops Claude Code from opening it.", naming the installed
agents that can read files.

**Levels.** High: a live token in a file no Claude deny rule covers. Medium: Claude Code is blocked, others can read
it. Info: the tool keeps the sign-in in Windows' credential store, a keyring or DPAPI, so the file holds no token.

**Fix.** For SEC-CREDFILE-* and SEC-SSH-NOPASS: one click adds a deny rule to the user's own
~/.claude/settings.json (`FixPlanner.DenyRead`, the same insert and undo as the hardening profile): the file itself
for a credential file, the whole folder for ~/.ssh, ~/.azure and gcloud. The secret file is never touched. History is
advice only: close the shells, delete the lines, change the key. The existing per-key findings for ~/.npmrc and
~/.pypirc (rotate the key) stay; the new finding is about who can read the file.

**AI chat logs: existence only.** Hard rule 1 holds and the never-read list is unchanged. ~/.claude/projects,
~/.codex/sessions and ~/.gemini/tmp are checked for existence only, through the reader's own resolve step, and the
Info finding says keys pasted into a chat are kept there and other agents can read them. No deny rule is offered for
Claude's own transcripts: whether `Read(~/.claude/projects/**)` affects `/resume` is undocumented, and a blanket rule
would block Claude's auto memory and saved tool outputs in the same folder, so per the brief it is dropped.

**Exports.** Paths are written in %USERPROFILE% form (`Reporting/ExportPaths.cs`), with the kind and count only.

## 36. Aurora glass (F14, owner-approved 2026-10-21)

The window takes the owner's "Aurora glass" design (the mockups in the Advisor's aiguard-aurora folder). Visual only:
no change to scanning, levels, findings or fixes.

- **Theme** (`Theme.xaml`): a navy ground (#0A0E1F) with three soft radial glows (violet, cyan, pink) behind
  everything; glass panels (a white 7% to 2% fill, a 9% hairline, radius 18); a violet-to-cyan accent gradient for
  primary buttons and the selected menu item. Every colour, gradient and glow is a theme brush; High Contrast maps
  each to a system colour and hides the glows and the operator art (`Visibility.Decor`). No drop shadows: they cost
  a lot in WPF and the glass reads without them.
- **Left menu** (220 px): the RAVIONIX mark, then Command center, Agents, Findings, Add-ons, History (still the
  TabControl, so arrow keys, access keys and the selected-section binding are unchanged; the tab order now follows
  the menu), and Protection. Red badges: agents with full control, High findings. At the bottom, the operator
  (the owner's art) with Watch's state: "ON GUARD, Watching N folders, and every AI agent that starts", or
  "Watch is off" with Turn on (the safer direction, so it never asks).
- **Top bar** on each page: its name, the last scan, Scan again.
- **Command center** (was Overview): the ring with how many to check and the rating in words, a headline and what
  one click can fix, Fix N now and See all; Live protection with the same Watch and Start with Windows switches as
  the Watch panel (turning off still asks Windows Hello) and how less safe changes are confirmed; the four tiles
  with icon chips; the top three things to do, each with its level in words.
- **Minimum window** is 1024 by 700; the layout tests run there and at 1240 by 780.
- **F14b, agents.** The freedom meter (`FreedomMeter.cs`): one green-to-red bar with a white pin at the level (asks
  first 6%, some freedom 40%, a lot of freedom 72%, full control 96%), dashed grey for "Can't tell", always next to
  the level in words. Agent cards drop the coloured stripe; their chips are muted words with a small orange or red
  dot only where they need attention. Agent details and "See all permissions" are pages in the content area, so the
  menu stays; choosing another section closes them. On a permissions page each section is a glass card, and Copy
  and Open file show when a line is pointed at or has the keyboard; "Remove this rule…" shows on the risky lines.
  A folder open to every account (F12) has no meter: it isn't an agent's level.
- **F14c, calm and the rest.** Agents list cards (Advisor): one short sentence (`AgentCard.Brief`, else the first
  sentence of why) and at most two chips (`ListChips`, else the two that need attention most); the install place on
  one line, shortened in the middle with the full path in the tooltip; the rest of why and the notes are a muted
  paragraph under the details header. Every card is at most 83 px tall at 1240 wide. Findings rows: a severity
  stripe, the title, "level · where · agent" and "›"; the row's action shows on the selected row only. History has
  "How Undo works" beside the list. Watch and Protection are one page, the sixth menu section; the status bar, the
  tray and notifications still ask to "open" them, which now goes to that page, even before a scan. Motion: a 2 px
  hover lift on cards and tiles, and the ring easing in after a scan, both off when Windows' animations are off.
  An ellipsised one-line text carries its whole text in a tooltip; the layout test accepts exactly that.

## 37. First-run terms and scan motion (F15, owner request 2026-10-27)

The owner asked for two things: a scan that visibly works, and a first start where the user agrees, told honestly
that this is a beta that can miss things.

- **First-run terms** (`AgreementWindow`, `AgreementViewModel`, `Agreement/AgreementStore.cs`). Shown before anything
  is read, watched or scanned, including a start at sign-in. It says what the app does (reads AI tools' settings, only
  reads, never opens conversations, nothing leaves the PC), what it can't promise (it can miss things, can flag what is
  fine, a clean result proves nothing, not antivirus, Watch can't see inside a session), what we ask of the user, and
  the terms ("as is", own risk, no liability as far as the law allows). The user must tick the box themselves (never
  ticked for them) and choose "Agree and start"; Enter does nothing on its own. Quit, Escape or closing the window ends
  the app with nothing written. Agreeing writes `agreement.json` with only the text's version and the time (UTC).
  Raising `AgreementViewModel.CurrentVersion` shows a changed text to everyone once. A missing, damaged, oversized or
  older record shows the terms again.
- Research behind it: a clickwrap holds up when the terms are seen before acceptance, acceptance is an affirmative
  act (no pre-ticked box, no "using it means you agree"), and the version and time agreed are recorded
  (https://briffa.com/blog/best-practices-wrap-terms-and-conditions,
  https://www.sirion.ai/library/contract-management/clickwrap-agreement). Beta wording follows security vendors' beta
  terms (https://www.invicti.com/legal/betaterms). **The terms text is a plain-English draft, not legal advice; it
  needs a lawyer's review before release** (open item).
- **Scan motion** (`MainWindow.xaml` scan panel, `MainWindow.ScanMotion`): the indeterminate bar becomes a sweep that
  turns round the shield (1.4 s a turn) with two soft rings spreading out from it. It shows only that the scan is
  working; the scan has no total, so no percentage is shown (a determinate bar would be a guess). The real progress
  line (folder being searched, folders found) stays under it and is announced politely. Runs at 30 frames a second,
  only while the panel shows; nothing moves when Windows' "Show animations" is off, and the rings are hidden in High
  Contrast. The panel is the only content while scanning (the window behind is disabled), so per WCAG 2.2.2 note 4 a
  pause control is not needed (https://www.w3.org/WAI/WCAG22/Understanding/pause-stop-hide.html); Cancel is there.
- **F15.1 (Advisor):** the scan card is opaque (`Brush.Surface`, the window colour in High Contrast) instead of glass, so
  the start page behind it never shows through its text (WCAG 1.4.3).
- `agreement.json` is not signed with the F11 integrity key, so code running as the same user could write a fake
  agreement. Accepted (Advisor, 2026-10-27): a fake record only skips the consent screen; it grants no access and
  changes nothing the app does.

## 38. Full-screen scan view and rating colours (F17, owner-approved 2026-10-27)

The owner approved two mockups (the Advisor's design folder: scan-fullscreen.html, and option C of act-now-options.html).

- **Structured progress** (`Core/Projects/ScanProgress.cs`). `ScanProgress` keeps its text line and gains: the stage
  (`ScanStage`, in the order `MachineScanner.Scan` runs them), its state (running, done, stopped early, skipped), its
  final count, an AI tool found, a finding's masked title and severity, and on the last report the results' own
  totals. Plain Core data, no UI types. The scanner reports from each stage's start and end and from the tool probe.
- **Truthful counts.** Each stage reports its findings first, then its one final count; a count shown as final never
  changes (the view model ignores anything later for that stage). The folder search counts folders, every other stage
  findings. Leaked keys are put together from AI tools' settings and plain files, so stage 8 is named "Leaked keys"
  and counts all of them, computed when that stage ends (before stage 9). Stage 9 counts readable-key findings after
  the npmrc/pypirc fold. While scanning, the three counters are a running tally of the feed; at "Scan complete" they
  become the results page's totals (duplicates merged), so they can drop slightly at the end. Words are never a bare
  "Done": "12 folders", "No folders found", "3 to check", "Nothing found", "Stopped early" (amber), "Skipped",
  "Cancelled".
- **The view** (`ScanScreenViewModel`, `MainWindow.xaml` ScanView, `StageRing.cs`). Fills the window on the solid
  ground. Left: the radar (sweep and soft ring, 2.4 s a turn) inside an outer ring filled by stages ended, the title,
  the now line, Serious / Check soon / Good to know, Cancel; at the end "Scan complete", "N checks done" and
  See results. Right: Checks (waiting, spinner, tick or amber mark, words), AI tools found, Found so far (masked titles
  only, masked again in the view model, newest first, at most 60) and "Keys and passwords are never shown in full."
  A scan the user started stays on "Scan complete" until See results; re-reads after a fix, an alert or the tray go
  straight back. Watch's own checks never use this screen.
- **Motion and access.** The sweep, rings and row spinner run only while scanning, at 30 frames a second; with
  Windows' animations off they don't show, and the outer ring still fills. High Contrast hides the glows, sweep and
  rings and keeps the ticks and words. The feed's live region is polite and announces at most every 4 s
  (`AnnounceEvery`) with a LiveRegionChanged event. Below 1100 px wide the panels stack, radar first and smaller.
  Cancel takes focus when the view opens, See results when the scan completes; focus returns when it closes.
- **Rating colours (option C).** Act now: pill #E11D48 → #C026D3 with white bold text and a dot; ring #F43F5E →
  #D946EF. Check soon: #F59E0B → #F97316 with #1A1203 text. All clear: #10B981 → #14B8A6 with #03140F text. Feed tags
  use the same pills. High Contrast keeps the system colours. Measured (WCAG, both gradient ends; the card is
  `Brush.Surface` #0F1430 or the glass over the ground, #1B1F2F):

  | | Pill text | Ring on surface | Ring on glass |
  |---|---|---|---|
  | Act now | 4.70, 4.71 | 4.92, 5.22 | 4.46, 4.73 |
  | Check soon | 8.64, 6.62 | 8.41, 6.44 | 7.62, 5.84 |
  | All clear | 7.45, 7.59 | 7.12, 7.25 | 6.45, 6.57 |

- **F17.1 (Advisor).** The end is honest: "Scan complete · 9 checks done" only when all nine ran to the end; otherwise
  "Scan finished" and, in amber, "8 of 9 checks done · 1 stopped early" (or skipped, cancelled, not run). The radar's
  cone and edge start outside the inner ring, so the shield and its tick stay clean. The "Good to know" tag
  (#C3CBE3 on 14% white over the surface) measures 7.43 and is now in the contrast test. Check rows are a little
  tighter, so at 1240 by 780 the first feed lines show without scrolling.
- **F17.2 (owner: "after the scan it goes back to the main menu by itself").** Rule: once a scan the user started
  (button or start-up) reaches Scan complete / Scan finished, the screen stays until See results. Every re-read with
  the last folder search (a Watch notification's See details or fix, a re-read after a fix, coming back from the
  notification area) used to clear that hold and reset the screen; now, while the hold is up, it only refreshes the
  results behind it: the screen keeps its title, sub-line and counts, Cancel and the radar stay away (`IsScanLive`),
  and only See results leaves. Not reproduced: a harness with the real window, view model, Watch controller and Watch
  service, Watch on and a real read-only scan of this PC kept Scan complete up for 40 s; the owner's exact trigger is
  still to be confirmed. Regression test: ARereadBehindScanCompleteNeverClosesIt.
## 39. Signed package, self-check and every layer of protection (F16, owner-approved 2026-10-27)

The owner's goal: install, agree, scan; and if AI Guard's own files are changed, it must not run.

- **Package integrity.** The MSIX manifest declares `uap10:PackageIntegrity` with `Content Enforcement="on"`
  (Windows 10 2004 and later, our MinVersion): before each launch Windows checks every file against the signed block
  map and offers Repair or Reset if one was changed
  (https://learn.microsoft.com/en-us/windows/msix/desktop/tamper-protection,
  https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-uap10-packageintegrity). The
  installed folder under WindowsApps can only be written by Windows itself. A Store build gets the same from the Store.
- **Self-check at start (design change for the Advisor: new WinRT calls).** `Protection/SelfCheck.cs`, behind
  `IPackageFacts`; the real one is `WindowsPackageFacts`, through `Windows.ApplicationModel.Package.Current`, already
  used for the startup task (F10). It calls `VerifyContentIntegrityAsync()` (true when the package is unmodified; it
  checks content, not origin: https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.package.verifycontentintegrityasync),
  reads `SignatureKind` (Store or Developer accepted:
  https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.packagesignaturekind) and `Id.FamilyName`
  (name plus a hash of the publisher), which must be in `ExpectedPackage.FamilyNames`. It runs in `App.OnStartup`
  before the terms and before anything is read, watched or written. Changed, not ours, or Windows not answering:
  `ChangedAppWindow` ("AI Guard has been changed or damaged… It won't scan…", then Settings → Apps → Repair or
  reinstall, as text; nothing is opened or started) and the app ends. No package identity (a developer build): it
  runs, and the status bar and the Protection page say "Developer build: not protected". No NativeMethods change.
- **Fails closed until the owner acts.** `ExpectedPackage.FamilyNames` is empty until the Store reservation and the
  Artifact Signing identity exist (docs/signing.md), so an installed copy refuses to run until its family name is
  listed. The unsigned dry-run package (OID publisher, `SignatureKind` None) is refused too.
- **Protection page: every layer, honestly.** App files (checked at start), install folder (locked by Windows), who
  published it, AI Guard's records (F11 signatures), Watch being stopped (F11 heartbeat), less safe changes (Windows
  Hello or a typed word), and what none of them can stop: a program running as the user can still close AI Guard or
  change its records; antivirus-grade self-protection (ELAM/PPL) needs Microsoft's antivirus programme (MVI) and is
  out of scope. A developer build shows the first three as not there.
- **Signing pipeline.** `build/msix/package.ps1 -Name -Publisher` sets the identity; `build/msix/sign.ps1` signs our own
  download with Azure Artifact Signing through SignTool (`/dlib`, `/dmdf`, timestamp http://timestamp.acs.microsoft.com,
  then `signtool verify /pa`); the metadata file must live outside the repo, from
  `artifact-signing.metadata.template.json`. The Store build is uploaded unsigned and signed by Microsoft. No account
  was created and no secret is in the repo (tested). Owner actions in docs/signing.md.
- **Testing.** The owner declined Developer Mode and side-loading, so no self-signed certificate is installed. The
  self-check is unit-tested (unchanged Store/Developer, changed, foreign family, unsigned/Enterprise/System, empty
  list, Windows not answering, no package). Real install testing waits for a properly signed build.
- **Advisor sign-off (2026-10-27): the WinRT surface above is approved.** Two notes. *Signature kind:* Store and
  Developer are allowed; Microsoft documents Developer as a trusted certificate outside Enterprise/Store/System (an ISV
  outside the Store), which an Artifact Signing build should report, but which bucket its chain lands in is not
  documented. Any other kind is refused with its own message naming the kind, so the first real signed install shows
  it. *Limit:* a package self-signed with a certificate the user or an admin chose to trust can carry our family name
  and report Developer. The self-check guards against tampering with an installed copy, not against someone who already
  has admin trust rights on the PC.
- **No identities listed.** With `ExpectedPackage.FamilyNames` empty the check still fails closed, but as
  `NotConfigured`: "This copy of AI Guard was built incorrectly … Nothing on your PC was changed", not "changed or
  damaged". A changed copy is still reported as changed first. `package.ps1` with a real identity runs
  `AReleaseBuildListsOurFamilyNames` (AIGUARD_RELEASE=1) and refuses to pack when the list is empty; docs/signing.md
  has the release checklist.
- **Built and checked (2026-10-27).** `package.ps1 -Version 0.1.16.0` built
  `artifacts/Ravionix.AIGuard_0.1.16.0_x64_unsigned.msix` (83 MB, self-contained) with MakeAppx's full manifest
  validation; PackageManifestTests passed against it (AIGUARD_MSIX), including PackageIntegrity on. The Windows App
  Certification Kit is not installed on this PC (no Windows 10 SDK), so it was not run; installing it is an owner
  decision (it comes with the Windows SDK).

## 40. Screen readers reach every page (F18, accessibility, High; Advisor 2026-10-27)

Found while driving the running app through UI Automation for F17.2: only the menu items and the status bar were in
the automation tree. Two causes, both fixed:

- **The page.** WPF hands the selected tab's page to UI Automation through a content host named
  `PART_SelectedContentHost`; the left menu's template named it nothing, so no page content (Command center, Agents,
  Findings, Add-ons, History, Protection) was reachable. Now named.
- **The menu's own parts.** A TabControl's automation peer lists only its tabs, so the product name, the Watch line with
  Turn on, and each page's top bar with Scan again were missing too. `SideMenuTabControl` (the menu, still a TabControl)
  has a peer that adds those parts (`MenuBrand`, `MenuGuard`, `PageTopBar`) after the tabs.
- **List rows named by their type.** A list row is named by its item, so rows read out "Ravionix…TileViewModel" or a
  record's own text ("ScanLimit { Area = … }"). Every view model with an `AutomationName` now returns it from
  `ToString()` (a test keeps it so), and `ScanLimit`, `ProtectionLayer`, `AgreementSection` and the level legend return
  their words.
- **Tests** (culture project, `AutomationTreeTests`): the window's automation-peer tree is walked in-process (what UI
  Automation clients read), hidden parts left out. Each page's landmarks and main controls are reachable, the menu's
  Watch line and Scan again are too, the scan view (title, progress, Cancel, Checks rows with their state, tools, feed)
  and the first-run terms are, and no button, box, tab or list item is unnamed or reads out code. A scroll bar's own
  arrow buttons are left out, as screen readers skip them.
- **F18.1 (Advisor).** The radar's "Scan in progress" was a name on a Grid, which has no automation peer; it is now a
  text only screen readers meet (transparent, 1 px), shown only while the scan is live.

## 41. Scan polish: live counters, no feed, rounded-square chips, the terms again (F19, owner-approved 2026-10-27)

- **No findings feed on the scan view** (owner: the AI tools found are enough there; the findings are on the results
  page). The Checks panel takes its space: all nine rows and AI tools found fit at 1240 by 780 without scrolling. With
  no findings on screen, "Keys and passwords are never shown in full" went with the feed. The polite live region now
  says checks that ended and the counters ("Checking Claude Code: 2 to check. 1 serious, 1 to check soon, 1 good to know
  so far."), at most every 4 s, never a finding's title.
- **Counters climb during the scan.** Findings used to be reported in a burst at each stage's end, so on a real PC
  (where the folder search takes most of the time) the counters sat at 0 until the last seconds. Now they are reported
  as they are found: each project's Claude Code findings as that project is read (`ClaudeRules.ProjectFindings`, the
  same function `Evaluate` uses for the project part, so the final list is unchanged), each app's in the other-apps loop,
  and each add-on's as it is checked (`AddOnScanner.Scan(targets, onFound, …)`). Leaked keys and keys AI tools can read
  are still reported at their stage's end (they are put together, and folded, only then). The stage's end reports, per
  severity, what was not streamed yet, so what was reported always adds up to its one final count (tested), which never
  changes. The running row shows "3 so far"; its final words replace that. At Scan complete the counters still become
  the results' deduplicated totals (section 38).
- **Chips are rounded squares** (owner chose option C of chip-shapes.html): every pill (AI-tool chips, the rating label,
  level chips and pills, filter chips, menu badges, the BETA tag) uses one shared `Radius.Chip` = 8 (`Radius.ChipRing`
  = 11 for a chip's focus ring). Round icons, rings, dots and the switch stay round. A markup test bans
  `CornerRadius="999"`.
- **The terms, read again** (owner): "Terms" in the status bar and "Read the terms" on the Protection page open the same
  text read-only (`AgreementViewModel.ForReading`): the BETA tag and sections, "You agreed to version 1 on {date}" (or
  "Agreed on this PC" when the record can't be read), and only Close (Escape too). It never writes, creates or
  withdraws agreement.json (tested by content and timestamp).

## 42. The Command center agrees with itself (F20, Advisor 2026-10-27, option a)

Seen in the F19 results render: "2 serious risks need you" next to "AI agents 0 · All clear", and the Agents badge
saying something else again. Two causes:

- The AI agents tile left out agents with only settings left (uninstalled, InstallState.SettingsOnly, F8), while the
  ring counted their findings. Leftover settings still matter (a reinstall picks them up; other tools read them), so an
  uninstalled agent whose leftover settings have something to check now counts on the tile, the badge and the ring alike,
  and the tile says so: "1 to check · 1 from an uninstalled agent's leftover settings"; the badge's words add
  "1 uninstalled with leftover settings". Leftovers with nothing to check still don't count as an agent (F8). The red
  full-control dot stays for installed agents: an uninstalled one can't act until it is installed again.
- The tile counted agents with permission rows; the badge counted agent cards. A clean PC with Claude Code installed
  and no settings showed badge 1, tile 0. Both now count the same cards.
- The other tiles (Add-ons, Keys at risk, Fake AI apps) count within their own category; a test plants a risky add-on,
  leaked keys and risky settings and checks no tile says "All clear" over findings in its category. Tests:
  `TileCountTests` (leftover settings: tile = badge, wording; installed-only unchanged; harmless leftovers not counted;
  clean PC all clear).

## 43. Robot companion (F21, owner-approved design 2026-10-27; in three parts)

The owner's robot (the Advisor's `design/robot-wall-widget.html`, three.js 0.160) replaces the F14 operator art and,
in later parts, becomes Watch's notifier on the desktop. Parts: F21a the frames and the robot in the left menu; F21b
the desktop window (menu, hide, size, side, tray item); F21c notifications from the robot, with the toast as fallback.

- **No web engine at run time.** The robot is rendered once, at development time, by `tools/robot-render` (owner
  approved the two packages: three@0.160.0 and puppeteer-core 25.16.0, exact versions, lockfile committed, installed
  with `npm ci --ignore-scripts`, `npm audit` 0 vulnerabilities). puppeteer-core drives the installed Chrome or Edge and
  never downloads a browser; the page loads three.js from `node_modules`; every request that is not a local file is
  aborted. The tool is outside the solution and the package (tested); `node_modules` is git-ignored.
- **Frames.** 5 moods (sleep, calm, scan, happy, alert) x 24 frames, 255 x 240 PNG with transparency, 12 a second, each
  a 2-second loop played forward then back so it joins up. 1.9 MB in all (budget 3 MB, tested). Shipped as WPF
  resources; `RobotView` plays them natively, only while on screen, and shows one still frame when Windows' animations
  are off or in High Contrast. It is decorative to screen readers (its peer is neither content nor control); Watch's
  state is in words beside it.
- **Mood, from what the app already knows (no new reads).** A scan running: scan. Serious findings open or a Watch
  alert: alert (red eyes, soft red tint, the "!" held up), even with Watch off, so an alert is never hidden. Watch off:
  sleep. A clean scan in the last 30 s: happy. Otherwise calm (the shield in the right hand).
- **Setting.** "Show the robot in the app" (Protection page, on by default; off shows a plain shield), kept in Watch's
  signed choices file (`robotInApp`); a changed file is reported like the other F11 records.
- **F21b, the desktop robot.** `RobotWindow`: borderless, `AllowsTransparency` (a layered window, so every transparent
  pixel passes clicks through to what is under it; only the robot can be clicked), `Topmost`, never activated, no
  taskbar button, and owned by a hidden window so it is not in Alt-Tab. No Win32 call was added. Docked flush with the
  bottom corner of the primary monitor's work area (above the taskbar), Small 170 x 160 or Medium 221 x 208 DIP, right
  or left edge; it moves when the work area changes. Shown only while Watch is on, the robot is on, and it isn't hidden.
  A click opens AI Guard; the right-click menu: Hide for 1 hour, Hide until tomorrow (8 in the morning), Robot
  settings… (the Protection page), Turn off the desktop robot. The keyboard way is the tray menu ("Hide robot for 1 hour"
  / "Show robot"). A hide time that ends brings the robot back silently (checked every 30 s); no alert is replayed.
  Settings on the Protection page: in the app, on the desktop, size, side; kept in watch-settings.json (signed), read
  strictly (an unknown size or side falls back to the default).
- **Left-framed frames** (Advisor): a second set rendered with the camera on the other side, so on the left edge the robot
  still holds the shield and "!" in its right hand. Both sets 3.7 MB (budget 4.5 MB, tested); decoded per side and mood
  only when shown (tested).
- **Per-monitor DPI** (Advisor-approved): a manifest-free .NET 10 WPF app is only system-DPI aware (measured), so
  `app.manifest` declares PerMonitorV2 (falling back to PerMonitor) and asInvoker, nothing else (tested), and the csproj
  points to it. The WinForms analyzer's WFO0003 (asking WinForms apps to set DPI in code) is suppressed: this is a WPF app
  that uses WinForms only for the tray icon. PackageManifestTests passed against a fresh 0.1.21.0 package.
- The app now ends with its main window (`ShutdownMode.OnMainWindowClose`), as before: the robot and its hidden owner
  are windows too and must not keep it running. With Watch on, closing the window only hides it (`CloseToTray`), so the
  app and the robot keep running; Quit closes the robot and its owner, then ends the app (tested). The tray menu was
  checked at 1.5x (this PC is at 100%, so 150% was simulated by scaling the real menu): crisp. Tests and renders dock
  the robot to an off-screen work area, so nothing appears on the screen.
- The AI agents tile (F20 nit): "1 to check · 1 of them from an uninstalled agent's leftover settings".
- **F21c, alerts from the robot** (owner: "one is enough"). While the desktop robot is on screen, a Watch alert comes
  from it instead of a Windows notification; while it is hidden or off, the notification comes as before, so nothing
  is missed (tested both ways). Either way the alert is in the Watch panel. How much an alert matters comes from the
  freedom it gives: full control or a lot of freedom is serious (the robot turns red and, if chosen, plays Windows'
  own exclamation sound through `SystemSounds`, which follows the volume and mute); some freedom is "check soon" (a
  bubble only, no sound, no red); asks first or can't tell is "good to know" (listed only).
- **Robot style** (Protection page): Ask me ("… Keep this change?": Yes, keep it / No, undo it, or See details when
  there is no fix / Ignore), Just tell me (Got it / Ignore), Colour only (no bubble; pointing at the robot shows the
  words). An Ask bubble stays until answered or AI Guard is opened; the others hide after 15 s. "Play a sound when it
  turns red" (on by default). Both kept in watch-settings.json.
- **Answers use Watch's own actions only.** "Yes, keep it" is Watch's Keep (Windows Hello first; logged "Kept: …" in
  History only when confirmed). "No, undo it" only opens the usual fix preview in AI Guard, which asks again before
  anything changes; nothing is ever changed from the bubble (tested). "Ignore" is the existing "don't tell me again"
  list (Windows Hello first). "Got it" logs "Got it: …" in History ("Alerts you answered", kept in watch-settings.json,
  masked). An answered alert stays listed but no longer turns the robot red.
- **Access.** The bubble is a named element with named buttons and a polite live region that reads each new alert; in
  High Contrast it uses system colours and the robot is a still image.
- **F21c.1 (Advisor).** The bubble is 310 DIP wide with a 6 DIP margin inside the window (nothing clipped) and its
  buttons on one row, at Small and Medium (tested). The safer choice leads in the accent style: "No, undo it" in Ask
  (or "See details" when there is no fix), "Got it" in Tell. Keyboard: the tray item "Answer the robot" (shown only
  while a bubble is up) gives the robot window focus once and puts it on the primary button; Tab cycles the bubble's
  buttons; Esc closes the bubble without answering, and the alert stays in the Watch panel (tested). The window still
  never takes focus when it shows or a bubble appears.
- **F21d: the alert robot is steady** (owner, through the Advisor's updated `design/robot-wall-widget.html`, 2026-10-28).
  - In alert it glows red but does not shake or vibrate. `tools/robot-render/render.html` mirrors the design's three
    changes: no fast body wobble (`hover.rotation.z` has no alert term), eyes straight ahead instead of darting (no
    head shake), and no nodding while it talks.
  - Kept: the soft red tint, the red glow with its slow breathing pulse, the gentle float, the antenna, and the "!".
  - Only the alert frames were re-rendered, on both sides (`AIGUARD_MOODS=alert node render.mjs`). The other moods are
    byte-for-byte as committed. The frames total 3.6 MB, within `RobotTests`' 4.5 MB budget.
  - Measured on the alpha outline across the 24 alert frames: tilt wobble 0.85 → 0.12 px (left side 0.80 → 0.08), and
    outline change per frame 290 → 82 px. What is left is the float and the "!" pulse.

## 44. Repository hardening and contacts (F22a, owner-approved 2026-10-27)

F22 hardens the project itself and comes in three reviewed parts. F22a: the repository, release path and contact
details. F22b: fuzzing. F22c: startup hardening. `RepoHardeningTests` checks everything below that can be checked from text,
because workflows can't run locally.

- **Pins.** Every action in every workflow is pinned to a full commit SHA with its `vN.N.N` beside it (tested). New
  ones: `github/codeql-action` v4.39.1, `actions/attest-build-provenance` v4.2.2, `azure/login` v3.1.0.
- **CodeQL** (`codeql.yml`) runs on push to `main`, on pull requests, weekly (Monday 04:17 UTC) and by hand. It has
  two jobs: C# (Windows, SDK from `global.json`, a manual Release build) and JavaScript for `tools/robot-render` (no
  build, `node_modules` ignored). Both use the `security-extended` queries. The workflow has `contents: read`, and only
  the two analysis jobs add `security-events: write`. It gets no OIDC token.
- **Dependabot** covers NuGet (`/`), GitHub Actions (`/`, so updates keep the SHA pins) and npm in
  `tools/robot-render`. It runs weekly on Mondays, with one group per ecosystem and at most 3, 2 and 2 open PRs.
  Central package management and locked restore still apply to whatever it proposes.
- **SBOM.** CI writes a CycloneDX JSON SBOM of the Desktop app, with the tool pinned at 6.3.1, and uploads it as
  `sbom-cyclonedx`. See `docs/signing.md`.
- **Release workflow** (`release.yml`), prepared but not enabled:
  - It runs only by `workflow_dispatch`, with `permissions: {}` at the top.
  - Its one job runs only when the repository variable `AIGUARD_RELEASE_ENABLED` is `true`, in the protected
    `release` environment. That job alone gets `id-token: write` and `attestations: write`.
  - It signs through `build/msix/sign.ps1` with Azure Artifact Signing over OIDC, then attests build provenance for
    the `.msix`.
  - The repository holds no secrets: ids come from variables, and a test refuses `secrets.` in any workflow.
  - The owner's setup steps are in `docs/signing.md`.
- **SECURITY.md** follows https://ravionix.com/legal/responsible-disclosure:
  - Reports go to security@ravionix.com. We acknowledge within 3 business days and triage within 10.
  - Only the latest beta is supported. The safe harbour and out-of-scope wording is the page's own.
  - AI Guard adds its known limits: a program running as the same Windows user, and ELAM/PPL being out of reach.
  - It notes who makes the product (now: a free, open-source project by Nick J.). No conflict with the live page was found.
  - The README links to it.
- **Contacts in the app** (owner): ravionix.com's existing pages and addresses only, none invented.
  - The lines (`ViewModels/Contacts.cs`): the privacy policy (ravionix.com/legal/privacy, privacy@), the terms
    (ravionix.com/legal/terms, legal@), help (hello@), security reports (security@), and "… is a free,
    open-source project by Nick J."
  - Where they show: at the foot of the terms window, in both first-run and read-only modes, and on the Protection page
    under "Read the terms". The privacy facts start with the policy link and the company line.
  - They are **plain text**, each named for UI Automation (tested). Nothing in `src/` may contain `Process.Start`,
    `ProcessStartInfo`, `ShellExecute`, `Launcher.Launch`, `mailto:`, `NavigateUri` or `Hyperlink` (tested), because
    opening a browser or mail app would mean starting a process.
  - **The agreement version is not raised.** A contact line changes nothing the user agreed to, so nobody is asked to
    agree again.
- **F22a.1 (Advisor, owner approved the restore).** The signing job no longer installs the client tools with winget or
  searches the disk for the dlib, both soft spots in the one job that holds signing rights.
  - `Microsoft.ArtifactSigning.Client` 1.0.128 is pinned in `Directory.Packages.props`, referenced by
    `build/msix/Packaging.Tools.csproj` (`ExcludeAssets="all"`), and its content hash is locked in `packages.lock.json`.
    It is the package named on https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-signing-integrations.
  - `sign.ps1` restores in locked mode and takes SignTool and the dlib from exact paths
    (`…\bin\10.0.28000.0\x64\signtool.exe`, `…\bin\x64\Azure.CodeSigning.Dlib.dll`). It stops if either file is
    missing, and it no longer accepts a `-Dlib` path.
  - The release job adds the .NET 8 runtime that the dlib needs.
  - Tested: no winget, file search or `-Dlib` in the release workflow; the script's versions match
    `Directory.Packages.props` and the lock file.
  - 1.0.128 was the version the owner approved for the restore. The Advisor noted 1.0.146 exists: Dependabot will
    propose it, and it can be taken once reviewed.
  - CycloneDX now comes from the repository's tool manifest (`.config/dotnet-tools.json`, 6.3.1, `rollForward` off)
    through `dotnet tool restore`, not a global install (tested: no `tool install` in any workflow).
  - **Open item (accepted by the Advisor):** tool manifests pin a version but not a content hash. CycloneDX runs only
    in the read-only CI job, never in the signing job. If it should be hash-locked too, use a `PackageDownload` in a
    locked project and run it from its exact path.

## 45. Fuzzing with properties (F22b, owner-approved 2026-10-27)

F22b builds on M7a's seeded mutation fuzzer (section 20) rather than adding a second one or a library. No SharpFuzz or
FsCheck: the existing harness already gives seeds, mutations, a watchdog per input and replay, so nothing new was
installed.

- **Harness additions** (`Fuzz/FuzzHarness.cs`):
  - `AIGUARD_FUZZ=long` runs 50 times the normal rounds. `AIGUARD_FUZZ_ROUNDS` and `AIGUARD_FUZZ_SEED` still work and
    win.
  - A failing input is saved under `artifacts/fuzz-crashers/<target>/<sha256>.bin` (git-ignored), ready to move into
    `Fixtures/Fuzz/<target>/`.
  - Truncations can be skipped, for the corpus run.
- **Properties** (`Fuzz/PropertyFuzzTests.cs`). A broken property throws `FuzzPropertyException`, reported with the
  input like any other failure.
  - **A planted fake key is never shown.** Seven provider-shaped fake keys (made at test time by `FakeSecrets`, never
    stored) are planted between separators at input-derived places. Checked: `SecretDetector.Redact`, every
    `Scan` hit, and `PermissionText.Mask` (keys planted inside its 4,000-character window). None may show the key
    whole, or any 16 characters of it past the prefix the masked form keeps.
  - **MCP parser.** A seed `.mcp.json` carries keys in arguments, flags, env values, a URL's user info and path, a
    header and a wrapped command. In both dialects, every value the parser keeps must already be masked. Every other
    string (names, diagnostics) must be safe after `Redact`. Only keys that stand apart in the mutated input are
    checked: a mutation that glues characters onto a key makes something no detector calls a key.
  - **Bounded output.**
    - `DisplayText.Sanitize` stays within its limit + 11, with nothing invisible and no lone surrogate.
    - `CommandPatterns.Analyze` parts are never longer than the input + 256.
    - `JsonInput` error text stays under 2 KB, and at most 50 MCP servers are read with a limit of 50.
    - A TOML or YAML tree is at most 8 × the text + 256 (only `ConfigFormatException` is allowed).
    - `Redact` at most doubles the text.
  - **`SafeFileReader` limits.** For sizes at, just under and just over each limit:
    - A whole read is the exact bytes or `TooLarge` with nothing.
    - A prefix read is never longer than the limit, keeps the bytes, and sets `Truncated` exactly when it stopped early.
    - `OpenStream` refuses past the limit.
  - **.env, INI and shell profiles** have no parser of their own: the secret detector reads them as text. The
    `env-ini` seed (sections, `export`, `set`, `$env:`, quotes, CRLF, comments, an npm auth line, a publishable key)
    covers them.
- **Seed corpus.** Every file under `Fixtures/` (86 now) is a seed: whole, plus 12 mutations each (600 with
  `AIGUARD_FUZZ=long`). JSON also runs the MCP properties; TOML and YAML also run their readers.
- **Normal suite:** fixed seeds and rounds (300 for the text and MCP seeds, 40 for the reader, 12 per corpus file), about
  25 s in all. Per input: 1 s and 64 MB, or 2 s and 256 MB for the reader, under the same watchdog. `AIGUARD_FUZZ=long`
  runs the same tests longer. It is a local run, not in CI. The property tests share an xUnit collection with
  `RuleCachesTests`, because releasing the rule caches mid-run made the next mask rebuild its detector (over a second)
  and fail the per-input time limit (seen once in a full run).
- **Fuzzing found seven real problems, all fixed and each with a named unit test:**
  1. **A key in a URL's path** (`https://host/ghp_…`) was kept unmasked by the MCP, settings and Codex parsers, and in
     URL arguments, until the last `Redact` pass. `SecretMasker.MaskUrlCredentials` now also masks a path or fragment
     segment that starts with a known key prefix and has 16 or more key characters (`/sk-learn/` stays readable).
  2. **user:password@ with the scheme missing** (`://user:KEY@host`) was not masked. The scheme is now optional.
  3. **A key next to an escaped control character.** Display text writes a newline as `\u000A`, and the escape's last
     digit touched the key, so `Redact` and `PermissionText.Mask` (which sanitizes first) could show a key that sat
     beside a newline or tab, as in a multi-line `Bash(...)` rule. `Redact`'s matching copy now blanks `\uXXXX` and
     `\UXXXXXXXX` escapes as it already blanks punctuation.
  4. **An OpenAI key ending in `-`** (about 1 in 64) was never found, by `Scan` or `Redact`. The gitleaks pattern ends
     the key with `\b`, and there is no word boundary between `-` and a quote or newline. The pattern's own terminator
     group already ends the key, so the `\b` is dropped. This is a recorded local fix: `LOCAL_FIXES` in
     `tools/secret-rules/convert.py` (it fails if upstream changes), `localFixes` in the pack, and
     THIRD-PARTY-NOTICES.md. The JSON got the same single substitution by hand, because rerunning the converter would
     mean downloading gitleaks. Upstream: fixed by gitleaks PR #2240 (open), per its thread.
  5. **A private-key header was shown as written.** The private-key mask showed the `-----BEGIN … PRIVATE KEY-----`
     line, and its span hid any other key inside it from the redactor. A key written into the header was shown whole.
     Only the standard headers (plain, RSA, DSA, EC, OPENSSH, ENCRYPTED, PGP, with or without BLOCK) are shown now;
     anything else is "private key (body hidden)".
  6. **A key containing "false" or ending in "null" was allow-listed** (found by the long run). gitleaks' global
     allow-list regex `(?i)^true|false|null$` parses as `^true` or `false` or `null$`, not as the three bare words, so
     `Scan` and `Redact` let such a key through. About 1 in 290,000 random 40-character keys start with "true", contain
     "false" or end in "null", in any case (worked out exactly; an earlier "1 in 130,000" came from a simulation with too
     few hits). A second recorded local fix groups it, `(?i)^(?:true|false|null)$`, in `LOCAL_FIXES` (key
     `globalAllowlist`, which replaces the whole regex), `localFixes` and THIRD-PARTY-NOTICES.md. Upstream: already
     reported as gitleaks #2293, fix PR #2294 (both open).
  7. **`PermissionText.Mask` cut before it masked** (found by the long run). It sanitized to 4,000 characters, then
     redacted. Escaped control characters (6 characters each) push a key across the cut. The key then lost its end, or
     was followed by "…", and no rule matched it, so most of a key, or a whole one, could reach the permissions page.
     It now masks an 8,000-character window and cuts to 4,000 afterwards. A key that reaches the page starts before
     4,000 and is at most a few hundred characters long, so it is always whole in the window that is masked.
- **gitleaks' entropy floor for AWS key IDs** (changed in F22b.1, below). Upstream's floor of 3 skips about 1 in 5,000
  random AWS access key IDs (`AKIA` + 16 base-32 characters); the long run planted 377 of them.
- **Crash inputs committed** (`Fixtures/Fuzz/corpus/`, replayed by `RegressionInputsStayFixed`, which now also covers
  `text`, `mcp`, `corpus` and `reader` folders). Each was checked to hold no key-shaped text; the keys are planted at
  replay from the input's hash.
  - `private-key-header-rsa.bin` and `private-key-header-openssh.bin` (problem 5): mutations of the existing fake PEM
    fixtures.
  - `allowlist-key-containing-false.bin` and `allowlist-key-ending-in-null.bin` (problem 6).
  - `permission-text-key-across-the-cut.bin` and `permission-text-key-before-the-cut.bin` (problem 7).
  - The inputs for problems 1 to 4 are not committed: they carry provider-shaped fake keys from the seeds, which the
    repository's own secret scan would flag and which are not "obviously fake". Their unit tests reproduce each case
    with keys made at test time.
- **The long run** (`AIGUARD_FUZZ=long`, property tests only) ran for about 11.5 hours on 2026-10-27/28 before Claude
  Code stopped it because the machine was low on memory. It did not finish, so it is not a clean pass. It saved 478
  failing inputs: 377 under the entropy floor, the rest problems 6 and 7. All 478 replay clean with the fixes. Problems
  6 and 7 come from rare keys and long, control-heavy lines, which the normal suite's rounds do not reach.

### F22b.1: the AWS floor, upstream drafts, long-run memory (Advisor decisions, 2026-10-28)

- **AWS key ID floor lowered to 2.** The Advisor's ruling: in a security tool, a silent miss is worse than an
  occasional false positive.
  - This is the third recorded local fix, in `LOCAL_ENTROPY` in `convert.py`. It fails if upstream's floor is no longer
    3, and it is listed in `localFixes` and THIRD-PARTY-NOTICES.md.
  - Why 2 rather than none: it missed none of 2,000,000 random AKIA/ASIA IDs (the lowest was 2.66). It still skips
    filler placeholders such as `AKIA` + 16 × `X` (1.02), which removing the floor would report.
  - AWS's documented example key (`…EXAMPLE`) stays allow-listed by upstream's rule allow-list.
  - The property now checks every planted key again. All 476 saved long-run inputs still on disk replay clean (two
    were deleted before the replay), including the 377 low-entropy ones.
  - Tests:
    - `AnAwsKeyIdThatRepeatsCharactersIsFound`: 40 IDs under 3 are found and redacted. The example key and the
      placeholders stay quiet.
    - `OnlyTheAwsRuleHasALocalEntropyFloor`: AWS is at 2, and the other 220 rules' floors match a hash of the pack
      converted from v8.30.1.
- **Upstream records, not to be filed.** `docs/upstream/gitleaks-global-allowlist-precedence.md` (problem 6) and
  `docs/upstream/gitleaks-openai-trailing-word-boundary.md` (problem 4) give a repro (keys built at runtime), the cause
  and a fix. Both bugs are still on gitleaks `master` as of 2026-10-28, but both are already known upstream: problem 6
  as issue #2293 with fix PR #2294, problem 4 by PR #2240 (all open). So these are records, not new issues. Any
  comment upstream is the owner's call.
- **Long-run memory.** I measured before changing anything.
  - The managed heap grew about 6 KB per fuzz input with no ceiling in sight. The cause is the rule packs' NonBacktracking
    matcher caches (the growth F10.1 describes).
  - `RuleCaches.Release()` freed none of it, because the property tests held their own detector, and through it the
    old pack. That detector now comes from `RuleCaches.Lazy`, like the app's.
  - In a long run, `FuzzHarness` releases the caches every 2,000 inputs (`LongReleaseEvery`), counted across runs.
    The rebuild runs as an untimed warm-up, so it never fails an input's time limit.
  - The normal suite never releases, so it can't race a parallel test.
  - Failures kept with their input are capped at 100 per run (`MaxFailuresKept`); the rest are counted, and all are
    saved to disk.
  - Nothing else built up: no threads beyond one per input, and crash inputs go to disk.
  - With a release every 200 inputs, the heap after a full GC stayed flat over 1,200 random 2 KB inputs (0 MB, against
    11 MB without). `MemoryStaysFlatWhenTheHarnessReleasesTheRuleCaches` checks under 4 MB growth over 4 × 150 inputs
    and fails without the release. It runs in its own non-parallel collection, because other tests' allocations made the
    whole-process heap too noisy to measure in parallel. `FailuresBeyondTheCapAreCountedNotKept` covers the cap.
  - The long run has not been restarted.

## 46. Startup hardening (F22c, Advisor, owner-approved 2026-10-28)

The desktop app's first act limits what code can get into its process. `Program.Main` (the project's `StartupObject`, in
place of WPF's generated `Main`) calls `Native.StartupHardening.Apply()` before the `App` object, any window or theme.

- **Native surface added to `Ravionix.AIGuard.Native/NativeMethods.txt`** (pinned by `NativeSurfaceTests`):
  - Functions: `SetDefaultDllDirectories`, `SetDllDirectory`, `SetProcessMitigationPolicy`, and
    `GetProcessMitigationPolicy` for the read-back.
  - Types: `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`, `PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY`,
    `PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY`.
  - No `GetCurrentProcess`: the read-back uses the documented current-process pseudo-handle (-1).
  - All of it acts on this process only. None of it opens, reads or changes another process.
- **What is set, in order:**
  1. `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)`: DLLs that are loaded by name come from the app's
     folder, System32 and added directories (none). Not the current folder and not PATH.
  2. `SetDllDirectory("")`: takes the current folder out of the older search order too.
  3. Image load policy: `NoRemoteImages`, `NoLowMandatoryLabelImages`, `PreferSystem32Images`. No DLL from a network
     share or from a low-integrity location (a browser download folder, for example), and System32's copy wins over
     a same-named DLL dropped beside the app.
  4. Strict handle check (`RaiseExceptionOnInvalidHandleReference`, `HandleExceptionsPermanentlyEnabled`): an
     invalid handle stops the app instead of acting on whatever object reuses that number.
  5. Extension point disable: AppInit DLLs, global window hooks, Winsock LSPs and legacy IMEs no longer load into
     the app.
- **Not set, on purpose:** ACG (dynamic code prohibited), because .NET's JIT makes code at run time. Microsoft-signed-only
  images, because the app loads its own DLLs.
- **Failure never blocks start.** Each step is separate. A step Windows refuses (an older build, a policy set by an
  administrator) is recorded once. That means `Trace` output, which a debugger sees, and the Protection page's new
  layer "Code it loads", which says "Partly limited: Windows didn't accept …" or, when everything is on, what is
  limited. Nothing is written to disk; this adds no file and no log. Only the step's name and the Win32 error number
  are recorded.
- **Tests:**
  - `StartupHardeningRunsFirstAndSetsOnlyTheApprovedPolicies` (source): `Apply` is `Main`'s first statement,
    `Program` is the StartupObject, only the three policies, one set call each, and the read-back is on the
    pseudo-handle only.
  - `StartupHardeningIsAppliedAndWindowsReportsItBack` (culture project): applies the hardening to the test process,
    reads every policy back from Windows, then builds the main window off-screen and walks its automation tree.
    Because the policies can't be undone, every WPF window test after it in that process also runs hardened.
  - `TheProtectionPageSaysWhatHardeningDid`.
- **Checked on the real app** (test build from `artifacts\f22c-app`, 2026-10-28, owner at the keyboard):
  - Windows reports all five policies on for the running app (`Get-ProcessMitigation`, read-only), with ACG and
    Microsoft-signed-only off.
  - An out-of-process UI Automation walk (what Narrator uses) reads the main window: 83 named elements.
  - The owner checked:
    - the notification-area icon's menu opens;
    - turning Watch off shows the Windows Hello prompt, and cancelling keeps Watch on;
    - "Code it loads" shows as on;
    - typing works, and so does the Win + . emoji panel, which goes through the same text-input framework as an IME.
  - Nothing broke, so extension-point disable stays.
  - **Not tested:** a legacy (non-TSF) IME, because none is installed and installing one would change the owner's PC;
    modern IMEs use TSF, which this policy doesn't block. The MSIX StartupTask, because it needs the packaged app,
    and the owner has declined side-loading. Both are open items for the first signed package.

## 47. Tab speed (F24, owner bug, 2026-10-28)

The owner's Findings and Add-ons tabs were slow to open on a PC with 186 project folders and 1,575 items.

- **Measured first**, on an owner-sized fixture (`PlantOwnerSizedPc`: 200 project folders, 1,800 items, 100 add-ons),
  from choosing a tab to its first rendered frame, off-screen, on the developer PC:

  | | before | after |
  |---|---|---|
  | Findings, first open | 10,091 ms | about 75 ms |
  | Findings, again | 589 ms | about 16 ms |
  | Add-ons, first open | 393 ms | about 33 ms |
  | Add-ons, again | 212 ms | about 9 ms |
  | Search typed / cleared | – | 14 / 36 ms |
  | A row's details opened | – | 19 ms |

- **Cause.** The Findings list set `ScrollViewer.CanContentScroll="False"` (for smooth scrolling of tall rows), which
  turns WPF's virtualisation off, so every row was built. Each row's template also carried the whole details panel
  (text boxes, buttons, lists, about 40 bindings), only collapsed. So opening the tab built the details for every
  finding. The Add-ons list is grouped by agent, and grouping turns virtualisation off unless asked.
  Not the cause: switching tabs does no view-model work (the rows are built once per scan), and the search filter is
  a plain `Contains` over the rows.
- **Fix** (XAML only):
  - Findings: `CanContentScroll="True"`, `IsVirtualizing`, `VirtualizationMode="Recycling"`, and `ScrollUnit="Pixel"`,
    which keeps the smooth scrolling that `False` was there for.
  - The details panel is now a `FindingDetails` template, set on a `ContentControl` only while its row is selected.
  - Add-ons: the same, plus `IsVirtualizingWhenGrouping="True"`.
- **No loading skeleton.** The brief asked for one only if a tab still took more than about 150 ms; none does, so
  none was added.
- **Test:** `TheFindingsAndAddOnsTabsOpenQuicklyOnAnOwnerSizedPc` times each step against 750 ms, about 10 times the
  numbers above, which leaves room for slower CI machines and still catches a return of the 10 s. It also checks that
  the list virtualises, that fewer than a quarter of the rows are made, and that only the selected row's details
  exist.
- **F24.1 placeholder rows** (Advisor, for the owner's "until it loads"; `MainWindow.TabLoading.cs`):
  - WPF draws on the thread that makes the list, so nothing can appear part-way through making it; a skeleton has to
    go up before the list is made. So each list tab's first paint is timed (`TabLoadTimes`, for this session only,
    nothing stored).
  - When the last open of that tab took 150 ms or more, five placeholder rows are shown first, in one cheap frame.
    The list is then made behind them and replaces them. When it took less, or there is no time yet, the list is
    shown directly. On the PCs measured above the placeholders therefore never appear.
  - The placeholders pulse gently (opacity, 0.7 s, 30 fps), and not at all when Windows' "Show animations" is off.
    They use the theme's line brushes, which are system colours in High Contrast. Input is never blocked any longer
    than the list itself takes to make.
  - When the last open took a second or more, "Loading findings…" or "Loading add-ons…" is announced politely, and
    cleared once the list is there.
  - **F24.2: the first open is estimated** (Advisor). Before a tab has been opened in this session, its time is
    estimated from how many rows it lists: 0.2 ms a row for Findings, 0.4 for the grouped Add-ons list. On the fixture,
    600 listed rows took about 95 ms and 100 add-ons about 33 ms, and each figure is rounded up. Nothing is stored; no
    new file. On the fixture the estimate is 120 and 40 ms, so a fast PC still never sees the placeholders. The
    constants are tuned on the developer PC, though, so a much slower PC can still go without placeholders on its very
    first open; every later open is measured. Test: `TheFirstOpenIsEstimatedFromTheListsSize`.
  - Tests: `OnASlowPcPlaceholderRowsShowFirstAndAreThenReplacedByTheList` (a slow last open injected: the placeholders
    show on the first frame, the list replaces them, the announcement comes only past 1 s, and the next, quick open
    goes straight to the list) and `OnAFastPcThePlaceholdersNeverShow`.

## 48. Noise reduction (F26, Advisor, owner-approved 2026-10-28)

On the owner's PC, 1,575 findings were 274 different ones: the same allow rules, plugins and hooks repeated across 186
project folders. The scan screen counted raw findings ("Checking Claude Code: 1486 to check"), and that buried the
serious few. The results page already merged same-rule-same-file findings and folded copies (215 items).

- **Collapse** (`RiskEngine.Collapse`, after merging and copy folding):
  - A project folder's items that are identical (agent, rule, level, confidence, title, evidence and what else was
    found) become one item "in N folders", with every place listed.
  - A project's allow-rule item is titled with the project's name, so allow items are compared by their rules and
    titled "N projects let Claude …".
  - Items about your own or the machine's settings (no project) are never collapsed together with a project's: the
    same setting means something different there and is fixed in a different place.
  - One item per rule and agent, the different values listed: `CC-PLUGIN-ENABLED-PROJECT`, `CC-PROJECT-ADDONS`,
    `CC-HOOK-PROJECT`, `CC-ADDDIR-PROJECT`, `CC-MODE-BYPASS-PROJECT-IGNORED`, `VSC-MCP-PROJECT`, `VSC-MCP-UNPINNED`,
    `CC-HOOK-SESSIONSTART-PROJECT`, `CC-UNKNOWN-KEY`, `ACCOUNT-FOLDER-OPEN`.
  - Good-to-know project allow rules: one "Allowed without asking in your projects" item per agent, listed by rule
    with how many folders have each.
  - A plugin's ordinary hooks: one item per plugin. A hook that matched a dangerous pattern has its own rule
    (download-and-run) or a High level. Plugin hooks are now also kept apart by level within one file, so a dangerous
    one is always its own item.
  - No level changes: an item is as serious as its most serious part.
- **Every count uses the collapsed items:**
  - Tiles, badges, the ring and the rating already counted items, so F20's tile = badge = ring holds, and its tests
    pass unchanged.
  - The scan screen's final counters are now the report's own item totals. This is what the `Totals` comment already
    promised; the code had counted raw findings.
  - Each stage's final row counts its findings with the same engine (`RiskEngine.Tally`): "N to check · and M good
    to know", "Nothing to check · M good to know", or "Nothing found".
  - While a stage runs, the live counters count a (title, level) once, so they climb to about the final numbers
    instead of to 1,575.
  - The Overview's top action counts the places of a one-item-per-rule item ("15 folders any account can change").
- **Copies** (F8.2a's copy folding) were already in the items. On the owner's PC, 133 of the 186 folders are copies;
  they now count once everywhere, still listed under "Also in N copies".
- **Fixes stay per file.** A collapsed item's fix changes one file. For the removal fixes, the other folders are
  offered in the same preview as "Also remove it from the other N places that have it", unticked, each its own fix
  and undo record. This is the existing copies mechanism, worded for places. It is one checkbox, so fixing all 53
  places is a single tick, not one per place (`OneTickFixesExactlyTheListedPlacesEachWithItsOwnUndo`: exactly the
  listed places are changed, nothing else). Unfixed folders keep the item, now with fewer places. Watch is not collapsed (`RiskEngine.Build(result, collapse: false)`): it compares and names places
  folder by folder.
- **Details list at most 25 places**, then "…and N more places (every place is in the exported report)". Making
  hundreds of lines for a selected collapsed row put the Findings tab back at about 400 ms. With the cap it is about
  95 ms on the F24 fixture. That fixture now gives each folder something of its own, so it still lists about 200 rows
  after collapsing. Collapsed items keep at most 500 places.
- **The owner's PC, before → after** (counts only, same probe as the breakdown):

  | | raw findings | items before F26 | items after F26 |
  |---|---|---|---|
  | High | 23 | 10 | 9 |
  | Medium | 362 | 97 | 23 |
  | Info | 1,190 | 108 | 40 |
  | total | 1,575 | 215 | 72 |

  The scan screen now ends on 9 / 23 / 40. Claude Code's stage reads "14 to check · and 8 good to know".
- **Tests** (`Risk/CollapseTests`, `RedesignViewModelTests`):
  - 30 identical folders become a few items, each listing all 30 folders.
  - Good-to-know allow rules are one item listed by rule.
  - A collapsed item's fix plan is one file, with the other folders as separate plans.
  - The scan screen ends on the results' numbers.
  - Your own settings and a project's never collapse together.
  - A dangerous plugin hook stays its own item.
  - `AnItemInTwoFoldersIsFixedOneFileAtATimeAndStaysUntilBothAreDone`.
  - Updated: the copy-with-different-settings test (now one "2 projects let…" item), the open-folders item (one item,
    three places), and the stage-streaming test (the final count is never more than what was streamed).

## 49. Against cracked and fake copies (F23, Advisor, owner-approved 2026-10-28)

### The protection assembly

`src/Ravionix.AIGuard.Protection` holds AI Guard's checks of itself: the start-up self-check (`SelfCheck`, moved
from Desktop), the package-identity check (`WindowsPackageFacts`, `PackageIdentity`, `ExpectedPackage`) and the licence
seam. It has no WPF, no XAML and nothing serialised (a test pins this), so obfuscating it can't break bindings or
data. Desktop's startup task asks `PackageIdentity` too, so there is one identity check.

### 1. Release builds refuse to run unpackaged

- A Release build run outside a package (an extracted or copied exe) gets the new `SelfCheckState.Unpackaged`:
  "This copy of AI Guard wasn't installed from the Microsoft Store or ravionix.com, so it can't check that it's
  genuine." Then "Please install it from the Microsoft Store or ravionix.com." It then ends, through the existing
  refusal path, before the terms, before anything is read, watched or written.
- A Debug build keeps developer mode.
- The switch is compile-time: `DEV_UNPACKAGED` is defined only for the Debug configuration (the Protection project file),
  and `BuildFlavour.AllowsUnpackaged` is a constant. `SelfCheck.RunAsync` takes it as a parameter defaulting to that
  constant. The app never passes it, so a Release build has no setting or flag to turn on; tests pass it explicitly.
- CI builds and tests in Release. That is fine because no test launches the exe; the self-check tests run in both
  configurations.
- Tests: `AReleaseBuildWithNoPackageRefusesToRun`,
  `ADebugBuildWithNoPackageRunsAsADeveloperBuildAndSaysItIsNotProtected`, `AGoodPackagedCopyRunsInEitherBuild` (both
  values), and `OnlyADebugBuildMayRunOutsideAPackage` (the constant is only in Debug, matches the build, and the app
  doesn't pass it).
- Not yet checked live: the obfuscated Release exe run unpackaged. The old F22c test build was still running, and AI
  Guard runs one copy at a time.

### 2. The licence seam (behaviour unchanged)

- `ILicenseState`: `Current()` gives `LicenseInfo(Tier: Free | Pro, Source: None | Store | SignedFile, Holder)`, and
  `Allows(Feature)` answers for one feature.
- Four gates in four places ask it at the moment of use, never a flag cached at start, so patching one place unlocks
  nothing else:
  - Watch's start (`WatchViewModel.On`);
  - export (`MainViewModel.Export`);
  - fix-all (`FixAllAsync`);
  - the robot's desktop alerts (`RobotAlerts.Showing`; when refused, alerts are Windows notifications, so nothing is
    missed).
  Refused, the action does nothing and says "… is part of AI Guard Pro".
- The beta: `BetaLicenseState`, Free with every current feature, so nothing changes for anyone.
- Tests: `TheBetaLicenceIsFreeWithEveryFeature` and `EachGateAsksTheLicenceWhenUsedAndNothingIsCached` (a licence that
  says no, then yes, then no: each gate follows it at once).
- **Plan for the Store** (later, once tiers are decided; no Store API is added now): `Windows.Services.Store.StoreContext`
  from the packaged app. `GetAppLicenseAsync()` gives `IsActive`, `IsTrial` and `TrialTimeRemaining`, and
  `AddOnLicenses` gives the add-on that holds Pro. `Allows` reads the cached `StoreAppLicense`, refreshed on
  `OfflineLicensesChanged`, so it costs nothing per call and works offline, as the Store keeps licences offline. Buying
  goes through `RequestPurchaseAsync` for the add-on.
- **Plan for signed licence files** (for our own download; no file format is added now):
  - A small JSON file (holder name, tier, issued, expires a year after issue, licence id) with an Ed25519 signature,
    checked against our public key compiled into the protection assembly.
  - The holder's name is shown in the app ("Licensed to …").
  - A revocation list of licence ids ships in each app update, so revoking needs no network.
  - `Allows` checks the signature, expiry and revocation each time; for a file this small that is microseconds.
  - Nothing goes online, as for the rest of the app.

### 3. Light obfuscation (Release only)

- Tool: Obfuscar 2.2.50 (MIT; maintained: 3.0 betas through 2026-09).
  - The owner approved it in the session; the Advisor checked the package. It is a .NET Framework console tool that
    ships a BAML reader and Mono.Cecil.
  - It comes in as `PackageReference ExcludeAssets="all"` in `build/obfuscate/Obfuscation.Tools.csproj`, hash-locked in
    `packages.lock.json`. `ExcludeAssets` also keeps its `build/obfuscar.props` out; a test checks that.
  - `obfuscate.ps1` runs `tools\Obfuscar.Console.exe` by exact path after a locked restore, fails closed if it is
    missing, uses absolute config paths (the tool deprecates relative ones) and needs no network.
- Scope: `Ravionix.AIGuard.Protection.dll` only.
  - Public names are kept, because Desktop and the tests call them.
  - Private and internal names are renamed (34 on this build) and string literals hidden: the refusal and licence texts
    no longer appear in the dll.
  - No control-flow changes.
  - The `.pdb` is removed, since it would map the names back. The rename map stays under `artifacts\obfuscation\`,
    never in the shipped folder.
- `build/msix/package.ps1` runs it straight after the release publish, before packing.
- **Results:**
  - The full suite against the obfuscated Release output, run with `--no-build` and with the dll's hash checked before
    and after: Core 1363 passed, Culture 1394 passed, 0 failed.
  - Microsoft Defender (`MpCmdRun -Scan -ScanType 3 -File … -DisableRemediation`, read-only, definitions 1.463.10.0 of
    2026-10-28) found no threats in the obfuscated dll, the Release test output, the full self-contained Release
    publish (263 files) or the Obfuscar package.
  - SmartScreen can't be checked locally for an unsigned build: it is a reputation check on signed, downloaded files.
    It is checked on the first signed release.
- Test: `ObfuscationUsesTheLockedToolOnTheProtectionAssemblyOnly`.

### 4. Fake copies of AI Guard

- AI Guard joins the fake-app vendor pack (`ravionix-aiguard`).
  - Only a name with a Ravionix marker claims it (Advisor: fairness and false positives): Ravionix/RAVIONIX AI Guard,
    Ravionix/RAVIONIX Guard, and our exact exe name Ravionix.AIGuard.Desktop(.exe), which is caught through a
    shortcut's target. Names are compared after lookalike folding, so "Rav1onix AI Guard" is caught.
  - The one keyword is "ravionix".
  - "AI Guard", "aiguard" or "A1 Guard" alone are generic names other products use, so they give no finding at all,
    signed or not. It is not ours to call another company's product a fake. Reading the program's own version info
    (CompanyName, ProductName) as a further marker is left out: the managed API opens the file outside `SafeFileReader`.
  - No publishers yet: the project's Authenticode signer is added when the certificate exists.
- The scan is told which copy is running (`OwnCopy`):
  - its program folder;
  - its package family;
  - whether it is a developer build;
  - the families in `ExpectedPackage`. The CLI passes its own folder.
- Anything else using the name becomes one High finding, `FAKE-AIGUARD-COPY`, "A copy of AI Guard from an unknown
  source": an unsigned or wrongly signed program, a lookalike, a shortcut to a script, or a Store package outside our
  families. It keeps its location and reason, and fails closed until our signer and families are listed.
- Its fix is the existing "fake-shortcut" guided steps (find the shortcut, delete it): AI Guard never deletes a program.
- The running copy is never reported. A developer build gets an Info note, `FAKE-AIGUARD-DEV-BUILD`.
- Findings that only say something couldn't be checked (a broken shortcut, an unreadable one, a signature not
  verifiable offline) stay as they were.
- Tests: `TheGenuineRunningCopyIsNeverReported`, `OurDeveloperBuildGetsOnlyAnInfoNote`, the unsigned / lookalike /
  renamed-copy / exact-exe-name theory, `ACopySignedBySomeoneElseIsHigh`, `AnotherProductNamedAIGuardIsNotCalledOurs`
  (another vendor's signed or unsigned "AI Guard" gives nothing), and `TheFixUsesTheRemoveTheShortcutStepsNeverTheProgram`.

### Open items (F23)

- **A program's version info as a Ravionix marker** (possible later design change, Advisor 2026-10-28). CompanyName,
  ProductName and FileDescription would let a renamed fake be recognised even when neither its name nor its exe name
  says Ravionix. `FileVersionInfo` opens the file through Win32, outside `SafeFileReader` and its no-links/no-reparse
  rules, so it is not used. If it is wanted: a small version-resource parser over bytes read through `SafeFileReader`,
  fuzzed like the other parsers.
- **The obfuscated Release exe, unpackaged, live:** to be shown once no other copy is running (one copy at a time).
- **SmartScreen:** checked on the first signed release.

## 50. Scan scope: Quick, Full and Custom (F25, Advisor, owner-approved 2026-10-29)

Three merges: F25a (Core, this section), F25b (the app: picker, "Where to search", results header, exports, privacy
facts), F25c (slow PCs: background priority, pause on battery, the time estimate, and the USB offer).

### F25a: the scope in Core

- `ScanScope` (Core/Projects/ScanScope.cs): the type (Quick, Full, Custom), the "Where to search" drive list (null:
  fixed drives), Custom folders, skip folders and the cloud mode. Plain data; `Plan(drives)` gives the roots to walk
  and a `NotSearched` entry, with the reason in words, for everything left out:
  - a drive that is not ticked (a Full scan names every one: "Network drives are off unless you tick them…");
  - a ticked drive that is locked or not ready, or not connected;
  - a ticked cloud drive while cloud folders are set to Skip;
  - each skip folder.
  A Custom scan names only what it was asked for. A root inside another root is walked once. A Custom scan with
  nothing picked has `HasSomethingToSearch` false (the app keeps Start off and says why, F25b).
- **Quick** walks no drive. Its project folders are the ones the AI tools record (`RecordedProjects`):
  - the project keys of ~/.claude.json, read through `ClaudeGlobalConfigReader`'s key allow-list, so a project's
    prompt `history` is skipped by the streaming extractor and never turned into a string (hard rule 1);
  - the names in Codex's `[projects]` table. Only the table's keys are used.
  Each path is data: it must be fully qualified, not a whole drive, and accepted by `SafeFileReader.Resolve` as a
  folder (not a link, not never-read, not online-only). The stage line is "Finding the project folders your AI tools
  record"; the scan screen's label is F25b.
- **Drive kinds** come from managed `DriveInfo` only (`ScanEnvironment.Drives`): fixed, removable, network, cloud,
  optical, other. Only fixed drives are on by default; an unknown network or virtual drive is off (Advisor).
  - Google Drive for desktop mounts a local-looking drive, so it is classed as cloud by its volume label ("Google
    Drive") or file system name ("GoogleDriveFS"). A heuristic, accepted by the Advisor; a renamed volume is missed and
    then counts as a fixed drive.
  - Label and file system are read only when the drive is ready.
- **Cloud folders** (`ProjectSearchOptions.Cloud`):
  - **Skip** (the default) decides by path alone, from `ScanEnvironment.CloudRoots`, before an entry's attributes or
    link target are used. A cloud folder, and a Custom folder inside one, is named and never listed, opened or checked
    for a link.
  - **LocalOnly** is the earlier behaviour (F8.2a): what is on this PC is walked, and anything with RECALL_ON_OPEN,
    RECALL_ON_DATA_ACCESS or OFFLINE is named from the listing and never listed or opened.
  - The walk lists folders through an internal `IFolderLister` seam. The guard tests inject a lister that throws if
    a forbidden folder is listed or link-checked: `CloudFoldersSetToSkipAreNeverListedOrLookedAtAndAreNamed`,
    `CheckingWhatIsOnThisPcNeverListsAnOnlineOnlyFolderAndNamesIt`, `ASkippedFolderIsNeverEnteredAndIsNamed`.
- A Custom folder keeps its real depth below its drive, so `MaxDepth` and the drive-root skips (Windows, Program Files)
  mean the same as in a whole-drive walk.
- `CloudFiles.IsUnder` now treats a drive root ("D:\") as containing everything on the drive; before, a trimmed root
  kept its separator and matched nothing below it.
- `MachineScanResult.Scope` (`ScanScopeReport`): type, start, duration, "Searched" and "Not searched" with reasons.
  Cloud folders the walk passed over are listed there as well as in the scan notes. Paths are kept as found; the app
  folds the profile folder when it shows or exports them (F25b, Advisor note c).
- `MachineScanRequest.Scope` decides the folder search when set. Without it, `FindProjects` works as before (CLI,
  tests). `ProjectSearchOptions.Cloud` defaults to Skip; the two OneDrive tests in `FoldAndSeverityTests` now ask for
  LocalOnly explicitly.
- Privacy test: `AQuickScanReadsOnlyTheProjectsTheToolsRecordAndNeverTheirHistory` puts a canary in a project's
  `history` in ~/.claude.json and checks it is in no finding and in none of the JSON, text and HTML reports.
- Timing on the test fixture (same tree, one test drive): Full 219 ms, Quick 12 ms.
- Review fixes (Advisor, 2026-10-29):
  - **Network and device paths.** `ScanScope.ReasonToLeave` decides from the path alone, before anything touches it.
    - A UNC path (`\\server\share`, `\\?\UNC\…`, forward slashes too), or a folder on a network drive letter, is left
      out ("A network folder. Network drives are off…") unless a network drive is ticked: resolving it opens an SMB
      connection and can hang.
    - A device path (`\\?\`, `\\.\`) is never searched.
    - This applies to recorded projects (Quick) and Custom folders.
  - **Quick with cloud folders set to Skip.** `RecordedProjects.Find` takes the scope, and a recorded project in a
    cloud root or on a cloud drive is named ("In a cloud folder…") and never resolved. LocalOnly resolves it through
    the placeholder-safe reader as before. The left-out folders join the scope report's "Not searched".
  - **Tests.** `RecordedNetworkDeviceAndCloudFoldersAreNamedAndNeverTouched` uses an injected resolver that records
    every path it is asked for. `ACustomNetworkFolderOrAFolderOnANetworkDriveIsLeftOutUnlessNetworkDrivesAreOn`.
  - **Drive readiness.** Every drive is asked at once, and the scan waits 2 s in all
    (`ScanEnvironment.DriveAnswerLimit`). A drive that has not answered is `Responding = false`, named "The drive did
    not respond, so it was left out", and never walked. Its question finishes in the background and is dropped. Test:
    `ADriveThatDoesNotAnswerInTimeIsListedAsNotRespondingAndLeftOut`. F25b builds the drive list off the UI thread.

### F25b: the app

- **The scan type.**
  - The start screen says which scan "Scan my PC" runs ("Quick scan: your AI tools and the project folders they
    record. No drive search.") and links to "Scan type and where to search". The panel matches "What this scan can't
    see": a solid card over a scrim, focus on Close, Escape closes it, and focus goes back where it was.
  - Quick (the default), Full or Custom. Quick or Full is saved and offered next time; Custom is for that scan only.
  - A Custom scan picks its own drives and folders (the Windows folder picker). With nothing picked, Start is off and
    the panel and start screen say "Pick at least one drive or folder for a Custom scan." (Advisor note e).
- **Where to search** (saved, used by every Full scan):
  - The drive list, ticked as saved. While the ticks are the default (drives in the PC), nothing is written, so a
    drive added later is included. A ticked drive that is unplugged stays ticked for when it is back.
  - Each drive says what it is ("USB or other removable drive. Only read, never run."). A locked or not-responding
    drive can't be ticked and says why.
  - Folders never searched, and cloud folders: "Skip them" (default) or "Check files already on this PC (never
    download)".
- **Storage.** In the signed watch-settings.json (`"search"`), read strictly: only full paths without control
  characters, up to 1024 characters and 64 of each list; unknown types fall back to Quick and unknown cloud modes to
  Skip. A file changed outside the app drops "Where to search" to the defaults along with the pause and the muted
  list: a skipped folder or drive could hide something. Watch saves it with its other choices
  (`WatchViewModel.SaveSearch`), so one save never undoes another.
- **Drives are read at scan time and when the panel opens**, off the window's thread (`ScanEnvironment.CurrentDrives`,
  2 s in all). `ScanEnvironment.FromCurrentUser` no longer reads them, so start-up never waits on a drive.
- **Sync roots** (`SyncRoots`, Desktop): `StorageProviderSyncRootManager.GetCurrentSyncRoots()`, read at scan time and
  added to `CloudRoots`.
  - Only each root's folder path is read. `SyncRoots.Facts` carries an Id only so the test can show it goes no
    further; the reader never reads it.
  - Any failure gives an empty list. Test: `ASyncRootsIdAccountAndEmailNeverReachTheScanOrItsReport`.
- **A re-read keeps the last scan's scope.** After a fix, an alert or the tray, the re-read uses the last scan's
  scope, not what is picked now, so the results keep saying what they cover.
- **What the scan covered.**
  - Every tab's header names the scan: "Quick scan today, 11:37 AM".
  - Command center has a "What this scan covered" card: type, time, how long; "Searched: …"; "Not searched", each
    with its reason; after a Quick scan, "Run a Full scan"; and "Scan type and where to search".
  - The profile folder is shown as %USERPROFILE% in that card, as in a saved report (Advisor note c).
- **Saved reports** (HTML, JSON, text) have the same section: "What this scan covered" / `scope` / the header lines.
  They go through `ExportPaths` like the rest of the report.
- **Privacy facts.** watch-settings.json's contents, and a new "Where a scan searches" section.
- **Tests:** `ScanScopeViewModelTests`.
  - Saved and read back; hostile section; changed outside the app.
  - A Custom scan can't start empty; ticks save, and an unplugged drive is kept; a locked or not-responding drive.
  - Scope used, Full after Quick, the re-read keeps the scope; folded paths in the card and in all three reports.
  - Sync-root Id.
- **Covering less asks first** (Advisor review, F11 promise). Saving a change that makes scans cover less goes
  through the confirm-it's-you check (Windows Hello or the typed word, `WatchViewModel.GateAsync`):
  - adding a folder to the folders never searched;
  - unticking a drive in the PC;
  - setting cloud folders back to Skip after "check what is on this PC".
  A "no" saves nothing: the tick comes back, the folder is not added, the cloud choice stays. It is listed as
  "Blocked: not confirmed" like F11's other refusals. Changes that cover more (ticking a drive, removing a skipped
  folder, checking cloud files on this PC, unticking a USB, network or cloud drive the user had ticked) and a one-off
  Custom scan never ask. Tests: `CoveringLessAsksTheUserToConfirmAndANoChangesNothing`,
  `CoveringMoreAndACustomScanNeverAsk`.
- **The fuzz time-out seen once during F25b** (Advisor asked for a check). The saved input
  (artifacts/fuzz-crashers/continue.config.yaml/bca281772eda76cc.bin, 132 bytes) run 200 times in isolation through
  every agent scanner: min 3.0 ms, median 3.4 ms, p95 5.2 ms, max 72 ms (the first, cold run; 36 ms after it); the
  YAML parse alone is 0.01 ms. Flat, so it was the busy full-suite run against the 2 s limit, not a slow parse.
- **Not changed:** the CLI still scans the way it did (no scope); F25c adds the time estimate, background priority,
  pause on battery and the USB offer.

### F25c1: slow PCs

- **Panel tweaks from the F25b renders (Advisor).**
  - With Custom picked, "Where to search" is hidden, so the Custom ticks can't be mistaken for the Full scan settings.
    A line says skipped folders and cloud folders still follow Where to search. (No expander: the markup tests
    keep panels non-collapsible.)
  - The "Add a folder" links were faint only in the render, which had no folder picker, so the commands were off.
    With one they use the link colour (#A5B4FC on #0F1430, about 9:1).
- **Background priority.** `SetThreadPriority` joins NativeMethods.txt with a comment line and the pinned list in
  `NativeSurfaceTests`.
  - `WindowsBackgroundMode` (Native) calls it with THREAD_MODE_BACKGROUND_BEGIN, and _END in the scope's Dispose, on
    the calling thread's pseudo-handle (-2), so GetCurrentThread stays off the list.
  - It is only ever entered from `ScanThreads` (Core): new dedicated threads, below-normal priority, background
    threads, joined, first failure rethrown (a cancel preferred).
  - The app's scan runs on one such thread (`ThisPcScanService.InBackground`), and with `ProjectSearchOptions.Background`
    set, the drive search runs on one per drive instead of `Parallel.For` (tests and the CLI keep the pool).
  - A refusal is counted with its error. The scan carries on at below-normal CPU priority, and the results and reports
    carry `PriorityNote` ("Ran at low processor priority only: Windows did not allow background mode (error N).").
  - The window's thread and pool threads are never put in background mode.
  - Tests: `ScanWorkRunsOnDedicatedBelowNormalThreadsInBackgroundModeEndedEachTime`,
    `AFailureOnAScanThreadIsRethrownToTheCallerAndACancelWins`, `TheFolderSearchUsesOneBackgroundThreadPerDriveAndFindsTheSame`,
    and `WindowsAcceptsBackgroundModeOnADedicatedScanThread` (the real call, on this PC: accepted).
- **Pause on battery** ("Pause the drive search while this PC is on battery", off by default, in Where to search).
  - Battery state comes from `Windows.System.Power.PowerManager.BatteryStatus` (Discharging) and its change event: a
    managed WinRT API, no native call. Any failure reads as plugged in.
  - A Full or Custom scan gets a `ScanPause`. The drive search waits on it between folders; a cancel still ends it.
  - Paused time is subtracted from the per-drive time limit and from the scan budget, so a long pause never makes a
    scan stop early. Reports say "took 5 min 00 s, paused 3 min 00 s on battery".
  - The scan screen says "Paused while this PC is on battery. The scan carries on when it is plugged in." (read out
    assertively), with "Carry on now, on battery", after which this scan doesn't pause again.
  - Quick scans never pause: they search no drive.
  - Tests: `APausedSearchWaitsAndPausedTimeNeverCountsAgainstTheTimeLimit` (a manual clock moved 10 minutes while
    paused), `ACancelEndsAPausedSearch`, `OnBatteryAFullScanPausesUntilPluggedInOrTheUserCarriesOn`,
    `AQuickScanOrTheSettingOffNeverPauses`.
- **The estimate** is the last finished scan of that type on this PC, said as such under Start: "… Last time it took
  12 seconds." Paused time is left out. None before one has finished, and none for Custom. Kept in the signed
  settings (`lastQuickSeconds`, `lastFullSeconds`); values below 0 or above 6 hours are ignored. Test:
  `TheEstimateIsTheLastFinishedScanOfThatTypeOnThisPc`.
- Privacy facts: the two new settings, and a paragraph on background mode and the battery check.

### F25c2: the USB offer

- **The setting.** "Offer to scan USB drives when they're plugged in" in Where to search, off by default. It widens
  coverage, so it never asks for Windows Hello. It works whenever AI Guard is running (window or notification area),
  whether or not Watch is on; when AI Guard isn't running, nothing happens.
- **Detection.** An `HwndSource` hook on the main window (it has a handle while hidden in the tray) takes
  WM_DEVICECHANGE (0x0219) only as a trigger. A 1.5 s debounce timer restarts on each message. Then
  `ScanEnvironment.CurrentDrives()` is read off the window's thread and passed to `UsbOffers.Check`.
  DEV_BROADCAST_VOLUME is never read and there is no new native call.
- **`UsbOffers` (Desktop/Watch).**
  - The drives present at start are not news; only removable drives that appear later are offered.
  - Each drive is offered once per session, keyed on letter and label. The volume serial needs a native call, so it
    is left out (Advisor).
  - Drives arriving together get one offer naming them all. An unanswered offer is replaced by one naming it and the
    new drives, so there is never more than one.
  - While a scan runs, the offer waits. When the scan ends, the drive list is read again and the offer is shown only
    for drives still there.
  - A locked (BitLocker) or not-ready drive is named, "plugged in but locked or not ready, so nothing was read", with
    "Got it". There is never a prompt to unlock it.
- **Where it shows** (an offer is a question, not a risk alert):
  - The robot, when it is on screen: `RobotNotices.ForUsb`, a neutral bubble that stays until answered, never red,
    no sound, tier GoodToKnow.
  - Otherwise, when the window is open: a banner at the top in the info colour, read out politely, with "Scan USB
    drive" and "Not now".
  - Otherwise `WindowsAlertNotifier.Offer`: a Windows notification with Scan and Not now in the installed app (only
    the buttons answer; a click on the body is not taken as Scan), or the tray balloon, where a click means Scan.
  - Offers are not Watch alerts: no badge, no count, no change to the robot's mood.
  - History (`WatchViewModel.LogAnswer`, signed, masked): "Offered to scan USB drive E: (USB STICK)", then
    "Scan: …", "Not now: …" or "Got it: …".
- **Scan.** `MainViewModel.ScanDrivesAsync` brings the window forward, only after Scan is chosen, and runs a one-off
  Custom scan of those drives only, with the saved folders to skip and cloud choice. The scan type picked for Start
  is not changed.
  - Nothing on the drive is run or opened beyond what any folder gets: it is listed, and only AI tools' settings files
    are read. Test `ADrivesAutorunShortcutsAndProgramsAreNeverOpened`: autorun.inf, a .lnk and two .exe files are
    never opened; a program is known by its name from the listing.
- **A drive pulled out mid-scan.** When a folder can't be listed and the drive's top folder no longer exists
  (`IFolderLister.Exists`, metadata only), that drive's search ends cleanly (`DriveSearch.Removed`). It is dropped
  from "Searched" and named in "Not searched": "Removed during the scan, so only part of it was searched." Test:
  `ADrivePulledOutDuringTheSearchEndsItCleanlyAndIsNamed`.
- **Tests:** `UsbOfferTests`.
  - Offered only after start and once per session; setting off; several drives in one offer, with a locked one only
    named.
  - Held during a scan and dropped if the drive is gone; an unanswered offer replaced; History and Scan reading only
    those drives.
  - The robot's bubble is a question, not an alert; in the window, a one-off Custom scan.
- **Privacy facts:** the setting, and a paragraph on the offer.

### F25d: live bug, scans crawled in background mode (owner's PC, 2026-10-29)

- **Seen.** On the owner's PC the d4c0043 build's scan at start (Watch on) sat on "Checking Claude Code" for more than
  5 minutes, nearly idle (2 s CPU, 19 KB read in 15 s), while other programs kept the disk busy. The build before F25
  finished that stage quickly.
- **Confirmed** with a probe (300 files of 64 KB, read uncached, on a dedicated below-normal thread, on that PC):
  | | Normal priority | Background mode |
  | --- | --- | --- |
  | No extra load | 300 files in 0.1 to 1.9 s | 5 to 7 files in 45 s |
  | With a write-through writer as load | 300 files in 0.3 to 0.6 s | 5 files in 45 s |
  Background mode (THREAD_MODE_BACKGROUND_BEGIN) also lowers disk priority to very low, and with the disk already busy
  Windows served about one read every 7 seconds.
- **Fixed.** Background mode is gone.
  - `WindowsBackgroundMode`, `IBackgroundMode`, `BackgroundScope` and `ScanScopeReport.PriorityNote` are removed, and
    `SetThreadPriority` is off NativeMethods.txt and the pinned list again.
  - Scans keep F25c's dedicated threads at below-normal processor priority only (`ScanThreads`; `OwnThreads` on the
    request and the search options). Disk reads run at normal priority, so a busy disk never makes a scan crawl.
  - The watchdog the Advisor suggested was not needed. It also could not have worked: a starved thread is stuck inside
    one read, and only that thread may leave background mode.
  - Guard test `ScansNeverUseWindowsBackgroundMode`: no source asks for THREAD_MODE_BACKGROUND or PROCESS_MODE_BACKGROUND,
    or calls SetThreadPriority or SetPriorityClass.
- **Quick scan's first row.** It said "Searching your drives for folders set up for AI tools", which a Quick scan
  doesn't do. The row now follows the scan type:
  - Quick: "Known project folders", "Project folders your AI tools record".
  - Full: "Searching the drives ticked in Where to search".
  - Custom: "… the drives and folders you picked".
- **Why it scanned.** The scan at start because Watch is on (`MainViewModel.ScanAtStartAsync`) says so under the
  scan screen's title: "Watch is on, so AI Guard checks your PC when it starts." A scan the user started shows no
  reason.
- Test: `TheScanScreenSaysWhatTheFirstStepDoesAndWhyAScanAtStartRuns`.

### Approved for F25b and F25c (Advisor, 2026-10-29)

- `SetThreadPriority(THREAD_MODE_BACKGROUND_BEGIN/END)`:
  - only on our own dedicated scan threads, never the UI thread or pool threads;
  - always END in a `finally`;
  - current thread only (no handles to other threads or processes);
  - one line in NativeMethods.txt;
  - if BEGIN fails, the scan logs it and carries on at CPU-only priority.
- `StorageProviderSyncRootManager.GetCurrentSyncRoots()` (WinRT, Desktop only), into `ScanEnvironment.CloudRoots`:
  - Path and ProviderName or DisplayName only;
  - never the Id, the account or SID, or an email; a test checks the scope export holds none of them;
  - an empty list on failure;
  - enumeration only.
- USB: an offer only (Scan or Not now), never an automatic scan. A locked or not-ready drive is listed with its
  reason, and repeated device messages are debounced.

## 51. Live mode watch for Claude Code (F27, Advisor, owner-approved 2026-10-29)

Design: E:\AI-PROJECTS\Advisor\RavionixAIGuard\design\F27-live-mode-watch.md (phases F27a to F27d). A mode switched
inside a running Claude Code session (Shift+Tab, the desktop app's mode picker) lives only in that session; reading it
any other way would break hard rule 1. Claude Code's documented hooks carry `permission_mode` in their input
(https://code.claude.com/docs/en/hooks), so an AI Guard hook, added with the owner's OK, tells AI Guard the mode and
nothing else.

### Empirical checks (2026-10-29, Claude Code 2.1.312, owner's OK on the owner's account)

- `claude -p` in throwaway project folders, with project-level command hooks on UserPromptSubmit, PreToolUse,
  PostToolUse and PermissionRequest. The probe hook kept only the event name and the mode. Everything was deleted
  afterwards.
- `permission_mode` is on PreToolUse, and on UserPromptSubmit and PostToolUse: `auto` and `bypassPermissions` were
  reported as such.
- A PreToolUse `"permissionDecision": "ask"` held in auto and in bypassPermissions: the command did not run (no
  marker file, no PostToolUse). Without the hook, the same command ran in auto. In `-p` there is no one to ask, so
  "ask" ended as a refusal; the interactive prompt is to be confirmed with the owner in F27c.

### F27a: the helper, the pipe and "Tell me"

- **aiguard-hook.exe** (src/Ravionix.AIGuard.Hook), framework-dependent .NET 10, no AOT and no new package (Advisor:
  measured first).
  - It references nothing of AI Guard's but the linked protocol file (Core/Watch/LiveModeProtocol.cs).
  - No P/Invoke, no network, no file reads, nothing started. It is in both shipping-assembly lists of the
    architecture tests.
  - It opens the pipe first, without waiting (`Connect(0)`). When AI Guard isn't listening it returns at once,
    without reading stdin.
  - Otherwise a streaming `Utf8JsonReader` allow-list takes five top-level strings: `hook_event_name`,
    `permission_mode`, `session_id` (SHA-256, first 16 hex, at once), `cwd` (%USERPROFILE% folded, either slash) and
    `tool_name`. Every other value is stepped over without being decoded. Input is capped at 64 MB, and reading stops
    once all five are found.
  - It writes one capped JSON message. It never writes to stdout or stderr, and always exits 0 (fail open).
- **Timing on the owner's PC** (30 runs each, 50 KB tool_input):
  - AI Guard not running: warm median 60 ms, p90 63 ms, max 85 ms (139 ms first).
  - AI Guard listening: warm median 72 ms, p90 77 ms, max 80 ms.
  Under the Advisor's 80 ms bar for shipping without AOT; above the design's 50 ms target. F27b's preview and the
  privacy facts say "adds about 0.07 s".
- **The pipe** (`LiveModeServer`, Desktop):
  - `RavionixAIGuard.LiveMode.<user SID>`, with `PipeOptions.CurrentUserOnly` on both ends: the access rule is this
    user only, and the helper accepts only a server this user owns.
  - It is opened as the first instance of its name. If another program holds the name, it doesn't start and the
    window says "Live mode watch can't start: another program is already using its connection on this PC." (Advisor
    note 4).
  - Two listeners, served off the window's thread. One message per connection, at most 1024 bytes within 300 ms;
    anything malformed, oversized or slow is dropped silently.
  - The strict reader takes version 1, strings only, known keys only, each capped.
  - Pipe data is untrusted: it can only reach the tracker, which at most raises an alert. In F27a the helper reads
    nothing back. F27c: the helper's only possible stdout is the fixed "ask" JSON or nothing, never allow or deny,
    never server text (Advisor note 1).
- **`LiveModeTracker`** (Core):
  - One alert per session per change into `auto` or `bypassPermissions`, not one per tool call. auto → bypass
    alerts again, because bypass is worse.
  - Going back to a mode that asks gives only a History line: "Claude Code asks first again in … (plan mode)".
  - Unknown events or modes, and session ids that aren't 16 upper-case hex, are ignored. At most 256 sessions are
    remembered. The folder is shown as sanitised text.
  - The alert is a Watch alert (`CC-LIVE-MODE-AUTO`, A lot of freedom; `CC-LIVE-MODE-BYPASS`, Full control). It goes
    through `WatchController.Present`: the panel, then the robot when it is on screen, else a Windows notification.
- **The robot** (`RobotNotices.ForLiveMode`): a red Tell-me bubble with the Windows sound when chosen, whatever the
  robot style, with Got it. "Ask me first in this session" comes with F27c (Advisor).
- **See details** on such an alert opens Watch's alerts on the Protection page; no scan.
- **The setting** (`WatchSettings.LiveMode`: Off by default, TellMe, AskFirst) is kept in the signed settings file.
  The server starts at launch when it isn't Off. Turning it on and off, and installing the hook into
  ~/.claude/settings.json, is F27b's Fix flow. Until then the owner's settings are never touched.
- **Guided steps** (`live-mode`): switch the session back with Shift+Tab or the mode picker; if you didn't switch it,
  look for what did. A pointer to F27d's lock is added only once F27d ships (Advisor: no unbuilt features in the UI).
- **"What this scan can't see"** gains "Mode switched inside a running Claude Code session". **Privacy facts** gain a
  "Live mode watch for Claude Code" section and the setting.
- **End-to-end check** (owner's PC): a `claude -p` session in a throwaway folder, with the real aiguard-hook.exe as
  its hook. A scratch listener on the real pipe received UserPromptSubmit, PreToolUse and PostToolUse with only the
  five fields and the folder folded. Claude finished normally. The folder was deleted afterwards.
- **Tests** (`LiveModeTests`):
  - Canaries in prompt, transcript_path, tool_input (nested) and a 100 KB tool_response never leave the helper.
  - Folding with either slash; bad input gives nothing.
  - Not listening: returns at once without touching stdin.
  - The real exe writes nothing and exits 0, listening or not.
  - One capped message per connection, the rest dropped.
  - The name-taken message.
  - One alert per change; going back is a History line.
  - The red bubble with Got it, whatever the robot style.

### F27b: turning it on and off, and what can stop it

- **The hook command.**
  - The installed app uses its App Execution Alias, `aiguard-hook.exe`. The manifest now has exactly two extensions:
    the start-up task and this alias, pinned by `PackageManifestTests`.
  - A copy that isn't installed uses the helper's quoted full path beside the app (`LiveModeHook.Command`).
  - The desktop project references the helper (aliased), so it is copied beside the app.
  - `package.ps1` publishes it self-contained into the package folder, so it runs on the app's own .NET, and fails if
    it is missing or not self-contained.
- **On** (Protection page, "Turn on Live mode watch…"): `FixPlanner.LiveModeOn`.
  - One group per event, appended to the user's `hooks` object (created when missing): UserPromptSubmit;
    PreToolUse, PostToolUse and PermissionRequest with the matcher `"*"`. Each runs the helper with `"timeout": 5`.
  - The user's own hooks are never replaced or changed, and an event that already has the hook is skipped.
  - The preview lists the exact JSON of each group, plus notes: about 0.07 s per action, what the helper reads, your
    hooks stay, restart open sessions. Then Windows Hello. It is then in the list of fixes with Undo, and only then
    is the setting saved on and the pipe started.
- **Off**: Windows Hello first, then `FixPlanner.LiveModeOff`. It removes exactly the hooks whose command is this
  copy's (the exact string), each with its group when it is the group's only hook. Nothing else is touched; a
  lookalike command elsewhere stays.
- **Undo**: undoing the hook asks Windows Hello (as every undo does) and turns Live mode watch off; undoing its
  removal turns it back on.
- **Unsafe files** (comments or trailing commas, changed since the scan) and an organisation's allowManagedHooksOnly
  get no plan and a reason (the existing SettingsFixWriter rules).
- **The scan.**
  - `ScanEnvironment.OwnHookCommand` (always set by the app) and `LiveModeOn` (the setting).
  - A user hook with exactly this copy's command is one Info note, `CC-HOOK-AIGUARD` "AI Guard's Live mode watch
    hook", in place of `CC-HOOK-USER`. A program merely named like the helper elsewhere stays a finding.
  - While Live mode watch is on:
    - `CC-LIVE-MODE-HOOK-MISSING` (Medium): no UserPromptSubmit or PreToolUse hook of ours.
    - `CC-LIVE-MODE-ALL-HOOKS-OFF` (Medium): disableAllHooks in any applying file (user, project, local, managed),
      naming the file and whose it is.
    - `CC-LIVE-MODE-MANAGED-ONLY` (Info): the organisation's allowManagedHooksOnly.
  - All three are in `RiskSnapshot.WatchedRules`, so Watch alerts when one appears. Guided steps: `live-mode-health`.
- **Tests:**
  - `LiveModeHookFixTests`: beside the user's hooks with exact JSON and exact-bytes undo; off removes only ours and
    keeps a lookalike; unsafe file and managed-only refused; Info note vs lookalike; health findings and watched rules.
  - `LiveModeSwitchTests`: lines first, then Hello, then the hook; a no at either step changes nothing; off needs
    Hello and removes only ours; undo turns it off.
  - `PackageManifestTests`.
- **Not tested live:** the alias in an installed package, and an interactive Claude Code session with the hook added
  to the owner's real settings. Both are for the owner, with this feature's on and off, before F27c.

### F27c: "Ask me first", and the Advisor's two F27b additions

- **The pipe now carries an answer.**
  - Messages are framed: two bytes of length, then at most 1024. The pipe is InOut.
  - For a PreToolUse only, the app answers one byte: `LiveModeProtocol.AskByte` (0x01) or 0.
  - The helper sends and waits under one 400 ms limit (`Program.AnswerLimit`). On 0x01 it writes its own fixed
    `LiveModeProtocol.AskJson`, Claude Code's documented `"permissionDecision": "ask"` with a fixed reason; otherwise
    nothing.
  - It never prints a byte it received, so the worst a program posing as AI Guard can do is make Claude ask more
    (Advisor note 1). Test: `APretendAiGuardCanAtMostMakeClaudeAskNeverAllowOrDenyOrPrintItsOwnText`, with replies
    0x01, 0x01 + "deny", 0x00, 0x02, "allow", JSON text and nothing.
- **Found while testing (fixed):**
  - The helper's send had no time limit. A server that accepted the connection but never read (a stuck AI Guard, or a
    squatter) would have held every Claude Code action until the hook's 5 s timeout. The write, flush and answer now
    share the 400 ms limit. Test: `AnAppThatDoesntAnswerCostsAtMostTheShortWait`, the real exe against a server that
    never reads, exits 0 with nothing printed (0.6 s including start-up).
  - A UTF-8 byte-order mark at the start of stdin (PowerShell's pipe adds one) made the JSON reader give up. It is now
    skipped. Claude Code doesn't send one; test `AByteOrderMarkSomeShellsAddIsSkipped`.
- **`LiveModeAskPolicy`** (Core, thread-safe, read on the pipe's thread):
  - "ask" only for a PreToolUse whose own `permission_mode` is auto or bypassPermissions;
  - and only when the setting is Ask me first, or the user chose "Ask me first in this session" for that session
    (until AI Guard restarts);
  - never allow, never deny.
- **The setting** (Protection, while on): "Tell me" or "Ask me first". Ask me first covers more, so it never asks for
  Hello. Back to Tell me asks Windows Hello first; a no keeps it asking.
- **The robot**, with Tell me: the live alert bubble offers "Ask me first in this session" (primary) and Got it, and
  stays until answered. The answer gives that session's hash to the policy and is logged in History. With Ask me
  first, only Got it.
- **The honest state line** (Advisor F27b note 2):
  - On but not listening: "On, but AI Guard isn't listening right now…". The app sets
    `MainViewModel.LiveModeListening` when its pipe opens, and clears it if the pipe can't open.
  - On but the hook missing from the last scan.
  - Off with AI Guard's hook still in the settings: "Off, but AI Guard's hook is still in your Claude Code
    settings…", and Turn off is then offered to remove it.
- **Another copy's helper** (Advisor F27b note 1):
  - A user hook running a program named aiguard-hook.exe from anywhere but this copy (`ClaudeRules.IsHelperCommand`
    looks at the program's file name only) is one Medium finding, `CC-LIVE-MODE-STALE`: "Live mode watch points to
    another copy of AI Guard". It replaces those hooks' CC-HOOK-USER findings. The text says to treat it as suspicious
    if you didn't install AI Guard there. It never makes a hook count as AI Guard's own.
  - "Point it at this copy…" (shown while on): both halves are previewed, then Windows Hello. First
    `FixPlanner.LiveModeRepoint` removes those hooks; then, from a fresh read, this copy's are added (`LiveModeOn`).
    Each half is its own fix with its own Undo.
  - Off leaves another copy's hooks as they are, as before.
- **Tests:** `LiveModeAskTests` (squatter theory; the ask policy end to end through the real server; the real exe
  against a server that never reads; the robot's button; Hello for back to Tell me; the state line; re-point) and
  `AByteOrderMarkSomeShellsAddIsSkipped`. The F27a tests now use framed messages.
- **Still for the owner's hands-on check:** that Claude Code's interactive prompt appears for "ask" in auto and in
  bypassPermissions (the `-p` checks showed the decision overrides both).

### F27d: the guided mode lock

Sources, checked 2026-10-29: https://code.claude.com/docs/en/managed-settings ("Deploy managed settings": paths,
drop-ins and how they merge, how managed sources combine, documents that can't be parsed, `/status`) and
https://code.claude.com/docs/en/settings-reference (`disableAutoMode`, `permissions.disableBypassPermissionsMode`,
both `"disable"`, scope "Any file").

- **What AI Guard shows** (Protection page, "Lock Claude Code out of bypass and auto mode"):
  - The exact file, `ModeLock.Json`: `disableAutoMode: "disable"` and `permissions.disableBypassPermissionsMode:
    "disable"`, nothing else. A test parses it.
  - Where: a drop-in, `C:\Program Files\ClaudeCode\managed-settings.d\aiguard-mode-lock.json`, not
    `managed-settings.json`. Claude Code merges `managed-settings.json` first and then every `*.json` in
    `managed-settings.d` alphabetically, so the lock never touches or replaces an existing policy file. (This is a
    choice on top of the design's wording, which named `managed-settings.json`; for the Advisor.)
  - Numbered steps with no elevation by AI Guard: paste into Notepad and save to Documents (Save as type: All files),
    create the folders in File Explorer, and move the file in. Explorer asks for administrator permission itself.
    Then Check again, then restart open sessions. Copy puts the text on the clipboard; the clipboard service's comment
    now says it carries this fixed text as well as file paths.
  - AI Guard never writes the file, elevates or starts a process. A test checks that nothing appears under
    Program Files after Copy and Check again.
- **Someone else's policy.** Claude Code's default `managedSourcesBehavior` is `"first-wins"`. It uses only the
  highest-ranked source with at least one policy key (any key but `managedSourcesBehavior` and
  `wslInheritsWindowsSettings`): server-managed settings, then the HKLM policy, then the managed files merged. The
  HKCU policy is a user-writable fallback, not an admin source.
  - HKLM policy with a policy key: a file would be passed over, so there are no steps. AI Guard shows just the two
    settings (`ModeLock.Lines`) and "Ask your IT administrator to add the two settings below to it."
  - Only a `managed-settings.json` (or another drop-in): the steps are still offered, since the drop-in merges beside
    it and leaves it as it is (the owner may have made that file on a home PC). Advisor: the line "if it's your
    organisation's, ask your IT administrator first" comes before the steps, not after.
- **The check** (`ModeLock.Evaluate`, read-only, from the scan):
  - Follows first-wins: HKLM when it has a policy key, otherwise the files, where a later file's single value
    replaces an earlier one. With `"merge"` in the highest source, a lock in any admin source counts.
  - States: On, Partial (one of the two), Skipped (written only in a source Claude Code passes over), NotSet.
  - A managed document Claude Code can't read is listed. The text says that if it isn't valid JSON, Claude Code won't
    start at all.
  - `CC-LOCK-BYPASS` and `CC-LOCK-AUTO` now come from this check, so a lock in a skipped file no longer reads as
    "blocked by policy". New Info `CC-MODE-LOCK-SKIPPED` says the lock does nothing there.
  - The parser now knows the two control keys (no "unknown key" note for them), reads `managedSourcesBehavior`, and
    records whether a document has a policy key.
  - Server-managed settings can't be seen. A new "What this scan can't see" entry points to `/status`.
- **Watch the lock** (`WatchSettings.ModeLockWatched`, offered once the lock is on):
  - On at once. Off asks Windows Hello first, and a no keeps it.
  - While on, the scan raises Medium `CC-MODE-LOCK-GONE` when the lock isn't fully in force ("only half there" or
    "gone"). It's in `RiskSnapshot.WatchedRules`, so Watch alerts.
  - Watch also watches the lock's folder and `ClaudeCode` folder, and reacts to the lock's file name,
    `managed-settings.json` and `managed-settings.d`.
- **Undo:** the steps to delete the file as administrator, shown once the lock comes from that file. If Watch the lock
  is on, they say to turn it off first.
- **Tests:** `ModeLockTests` (file content; ranking; later drop-in; merge; unreadable; HKCU isn't a lock; the
  watched finding) and `ModeLockViewModelTests` (writes nothing; Check again; Watch the lock and Hello; registry case;
  unparseable file; saved setting; watched folders).
- **Open for the Advisor:**
  - `ClaudeRules.Locks.From` (mode findings such as `CC-MODE-BYPASS-BLOCKED`, posture and the permission pages) still
    treats every managed document as applying. Making the whole chain follow first-wins is a wider change and was
    left out of F27d.
  - The design said `managed-settings.json`; F27d uses the drop-in instead (see above).
- **Advisor review (merged as 068ee89):** the drop-in is approved; never touch an existing policy file. With only a
  `managed-settings.json`, the steps stay, and "if it's your organisation's, ask your IT administrator first" comes
  before them. `Locks.From` follows the ranking in F27e.

### F27e: every lock follows Claude Code's ranking of managed sources

Advisor: if a lock in a skipped managed source reads as in force, AI Guard says "bypass is blocked by policy" when it
isn't, and false reassurance matters more than a missed finding.

- `ModeLock.Sources(model)` gives the admin managed documents Claude Code applies, and `ModeLock.InForce` gives a
  lock-like key's value in them. Under first-wins: the HKLM policy alone when it has a policy key, otherwise the
  files, where the last one to set the key wins. Under `"merge"`: the strictest value in any admin source.
- `ClaudeRules.Locks.From(model, chain)` takes the scan model. Admin documents in the chain count only through
  `InForce`. User, project and an applied HKCU policy count as before. `allowManagedMcpServersOnly` is read from every
  admin source, as the docs list it among the cross-source keys. The new `BypassBy` and `AutoBy` name the document
  that holds each lock.
- Everything that said "locked" now goes through it:
  - the `CC-MODE-*-BLOCKED` findings, the posture's effective mode, the agent card's chips and Make it safer;
  - the permission pages' "Bypass mode: locked off" and "Auto mode: turned off" lines and the summary's bypass row,
    which before picked any document in the chain with "disable";
  - the `CC-LOCK-HOOKS`, `CC-LOCK-RULES` and `CC-LOCK-MCP` notes, now located in the source that applies;
  - Live mode watch's `allowManagedHooksOnly` note and its refusal to turn on, and its disableAllHooks note, which
    no longer come from a skipped file.
- Left as they are: other rules that read managed documents (permission rules, hooks and servers declared in a
  skipped managed file) still treat them as present. They raise findings rather than give reassurance.
- **Tests:** `ManagedRankingTests`. With an HKLM policy and a lock only in the file: `CC-MODE-BYPASS` High, no
  BLOCKED and no `CC-LOCK-*`, posture `bypassPermissions` and Automatic, pages say "can be turned on" and "available",
  and no "locked off" chip. Also: a later drop-in loosening the lock, "merge" taking the strictest value, and Live
  mode's managed-only and all-hooks-off notes.
- Advisor approved; merged as fafe798.

### F27f: a managed file Claude Code skips never reassures

The Advisor's check after F27e: anything from a skipped managed document that lowers a level or counts as protection
follows the ranking. Findings that only raise concern stay, and are labelled.

- `ClaudeScanModel.AppliedManaged` (`ModeLock.Sources`) and `AppliedChain` (`UserChain` without skipped admin
  documents), plus `IsSkipped(doc)`. `UserChain` still holds every document read; its summary now says to use
  `AppliedChain` for anything that reassures.
- Switched to the applied documents:
  - the posture (default mode, hooks count) and the agent card (mode, "Run commands: blocked", keys blocked);
  - the permission pages (mode lines, Blocked, servers, plugins) and the summary rows;
  - the add-on inventory (plugin and server on or off);
  - the deny rules given to the leaked-keys and readable-keys stages (`MachineScanner`), so a key file is never "blocked
    from reading" by a skipped file; and `FixPlanner`'s "a deny rule already blocks this";
  - plugins switched off for plugin hooks and servers in the findings;
  - `disabledMcpjsonServers` for project servers.
  - Switched-on settings (`enableAllProjectMcpServers`, `enabledMcpjsonServers`) still count from every file, since they
    raise concern.
- The views show what is in force, so a skipped file's allow rules no longer appear on the permission pages or raise
  the card's level. Its findings stay:
  - each one gets " (in a managed file Claude Code currently skips)" on its title;
  - and a sentence in Why: Claude Code skips it because the HKLM policy outranks it, and it applies again if that
    policy is removed (`ClaudeRules.LabelSkipped`).
- Left as they were: `FixPlanner.ManagedPlugin` and `FromManaged` still refuse to edit what any managed file names.
  That's caution, not reassurance.
- **Tests:** `SkippedManagedTests`. A skipped `managed-settings.json` holds defaultMode "default", deny Bash and
  `Read(~/.aws/**)`, a disabled plugin, a disabled server and a hook. Each test first shows the protection while the
  file applies, then its absence under an HKLM policy:
  - the posture stays bypassPermissions;
  - no "Run commands: blocked";
  - the AWS key file is High with "No deny rule stops Claude Code" (the Advisor's extra test);
  - the plugin and the server stay on;
  - the hook is still reported, labelled.

## 52. Scan and session comforts (F28)

Five additions on `f28/scan-ux`. None of them changes what a scan reads; the two that write settings use the signed
Watch settings file, which the scanner doesn't inspect.

- **Scheduled scans.** Off, every day or one day a week, at a local time, Quick or Full. The default is every day, Quick,
  at 12:00, for new installs and existing settings files alike. They run only from the running app's one-minute timer:
  no Windows task, no new process, no wake timer. `SchedulePlanner` is pure; `ScheduledScans.Check` says what to do and
  the window does it. A slot missed while the PC was off or the app was closed runs once at the next check, however many
  were missed. A slot waits 30 minutes while a scan or fix runs, while the PC saves its battery, or while a dialog or
  Windows Hello is waiting for the user. `LastRun` is saved before the scan starts, so a cancelled or failed scan is not
  retried until the next slot, and a Full scan covers a Quick schedule. Turning it off, or going from every day to once a
  week, asks Windows Hello.
- **A scheduled scan never narrows a wider one.** When the last search reached further (`MainViewModel.WiderThan`), a
  scheduled Quick scan re-reads that search at its scope with the folders the AI tools record added
  (`MachineScanRequest.AddRecorded`), and a scheduled Full scan after a Custom one joins that search's folders to its own
  walk (`JoinSearch`). Each is one pass, and a walk's own limits stay reported. Findings, coverage and later refreshes
  keep their reach. Only a scan the user started gives up the results before it has new ones, or replaces what Watch
  watches.
- **Scans nobody asked to see are compared.** A scheduled or quiet scan goes through `WatchService.Compare`, as a Watch
  check does: `Merge`, then `RisesTo`, an alert through the normal path, then the baseline moves. Folders and risks it
  didn't read stay, and it only adds to the folders watched. Watch's narrow snapshot stays for live checks, which read
  settings only; a scan that read everything also compares every High, whatever its rule (`RiskSnapshot.Highs`). A new
  Medium waits for the user, and a kept finding is known but never told about, nor is a folder or agent level it
  sets: a level rise is quiet only with a High in that scope of a rule that sets exactly that level, and every such
  High kept; otherwise it alerts. A High is known by its masked evidence, in the alert and in its mute, so a changed line is
  new, one that only moved up an array isn't, and a mute never swallows whatever lands on its index. A High this scan
  didn't find leaves what is known, so it alerts if it comes back, unless the scan had a reason not to see it: outside the
  folders it read, a stage that stopped, or a file it couldn't read. Everything is sorted together, so an alert is titled
  by its most serious rise. A folder not seen before reads "found for the first
  time", not "now". A scan the user started still goes through `Start`.
- **Quiet scans.** A refresh or a scheduled scan while the window isn't in front runs behind the results with no scan
  view. The old results stay until new ones replace them, so a quiet scan that stops says so and leaves them in place.
  The header shows Cancel, and the battery pause with "Carry on now". Cancel isn't offered during the refresh on the way
  back from the notification area, as no results sit behind it; a scheduled scan can always be cancelled, and one that
  stops with the results let go returns to the start view. With the window in the notification area, results are let go
  again afterwards through the same path as hiding the window.
- **Keep this, I know the risk.** High and Medium findings can be kept after Windows Hello. A kept finding stays listed
  under "Kept on purpose" but no longer counts toward the rating, tiles, top actions or "Fix N now". The keep holds the
  level and `RiskEngine.KeepCover`: a print of each place, its path's casing aside, its rule and its evidence, all
  already masked, so it never depends on a full secret. The prints include places past the listing limits and copies
  folded out, since a scan with no list of copies shows those as places. A place is known by its file, rule and evidence,
  not its array index, so removing another entry doesn't end a keep. A copy folded out counts by its evidence alone: a new
  copy of a line the keep saw changes nothing, and a different line in a copy means the keep doesn't hold. Titles, summaries and the first path change with
  how far a scan looked, so they aren't part of it. A scan seeing fewer of the same places leaves the keep alone; a new
  place, a higher level or a change to the risky line ends it. An ended keep is pruned only when the scan read and parsed
  every file it is about and the finding is gone: a drive unplugged, a walk stopped early or a locked or malformed file
  proves nothing. A keep outside Claude Code's settings isn't pruned; History lists every keep with Stop keeping, so any
  keep can always be removed. A keep is always complete, so it can't hold for a finding it never saw: one in more than
  500 places can't be made, and past 500 keeps, 20,000 prints in all or a 768 KB file the next is refused with a plain
  message, so keeps alone can't fill the file. Existing keeps are never cut or dropped. Stop keeping needs no check, because it makes the app more watchful.
- **The settings file never outgrows itself.** It reads up to 1 MB, the limit every settings file has. `Save` checks the
  size first, and a change that wouldn't fit is refused with a message, in memory and on disk, because a file over the
  limit loads as defaults. A refused mute, schedule, pause or Live mode change reports failure and changes nothing.
- **Apply all the rest.** From the "Fix N now" walk, every remaining change on one list with its file and exact before
  and after, ticked by default, then Windows Hello. A removal that can't be undone (it holds a token) is listed unticked
  with its reason and the warning that the token still works, and that warning is repeated afterwards. Other places
  offer "Also remove it…", unticked, as the single preview does; ticking it ticks its row. Fixes are planned against the file as read, so a second
  change to a file re-reads it first, and a list backed out of still re-reads what the walk already changed. A change
  that then looks different, or a fix that is new, is not made; it goes on a second short list with its own Windows
  Hello. A fix skipped in the walk is not new. Nothing is applied that wasn't listed.
- **Sessions acting without asking.** The Live mode tracker remembers, in memory only, each session's sanitised folder,
  mode and times, so the robot and the Protection page can name every session in auto or bypass now. A session silent for
  two hours drops off, and turning Live mode watch off forgets them all, so a session still in bypass is news when it
  goes back on. The robot's menu also gains Scan now (read-only, the chosen scan type, Quick when a Custom scan has
  nothing picked; from the notification area it waits for the refresh to end) and Open.

When the settings file was changed outside the app, keeps are dropped, the schedule returns to every day and `LastRun` is
cleared, so a forged date can't quiet scheduled scans. The next check sets a new starting point without scanning.

## 13. Open items

- Backlog (F28 review): `Signer.Verify` and `Sign` read with uncapped `File.ReadAllBytes`, before `MaxBytes` applies.
  Older than F28.
- Backlog (F28 review): Watch's live check doesn't pass what is kept and compares by index, and a live alert can repeat on
  the next quiet scan. Muting a live alert can also re-alert once on the next quiet scan, because live and scan keys
  differ. Noise, not a hidden risk.
- Backlog (F28 review): `ScheduledScans` needs an in-memory guard on the slot, since a refused `LastRun` could repeat a
  scan. Only reachable from a file that re-serialises larger.
- Backlog (F28 review): a keep with no file prints is never pruned. Test builds only; History can stop it.
- Backlog (F28 review): Live mode changes Claude Code's settings before saving its own, so if that save is refused the
  app reports it and stays off, but the hook is left in place.
- Backlog (F28 review): the "in N places" keep message counts prints, which include evidence prints, so it can overstate
  the places.


- F16: list the real package family names in `ExpectedPackage.FamilyNames` once the Store reservation and the
  Artifact Signing identity exist; until then an installed copy refuses to run (section 39).
- F16: confirm SignatureKind on the first Artifact Signing install; adjust the allowed list (section 39).
- F16: the Windows App Certification Kit (comes with the Windows SDK) was not run; installing the SDK is an owner
  decision.

- F15: the first-run terms (section 37) need a lawyer's review before release.

- Plugin hooks are one finding per handler (28 on the owner's PC). Done in M6: the report groups them per plugin
  hooks file.
- Secret scanning: gitleaks 8.30.1 is installed locally (owner approved, winget). CI runs the same
  pinned version over the full history and the checked-out tree, independent of push ranges.
- The fake-app check (M5) needs Authenticode verification, which will extend the native surface. It
  needs Advisor review then (section 11).
- Paths marked inferred in section 2.3 need checking on a machine with those agents installed (beta).
- Add-on scanner (M4) gaps for uvx/pip packages, decoded hidden text and VS Code extensions: closed in G1
  (section 21). The installer allow-list decision is recorded in section 21, to be implemented after CI is green.
- Regression from M7a, found 2026-10-09 by the Medium breakdown on the reference PC (47 of 55 Mediums), fixed on
  branch fix/shallow-listing-skips: the folder walk records depth-limited folders only when the caller opts in
  (`reportDepthLimit`, used by the add-on content scan). The skills root, which is listed one level deep on purpose,
  no longer reports every skill as `CC-FILE-OVERSIZED`. Regression test: InventoryLayoutTests. Reference PC after the
  fix: 2 High, 8 Medium, 26 Info (was 2 / 55 / 26).
- Open severity question (Advisor, 2026-10-09): `CC-HOOK-PLUGIN` stays Medium for now. On the reference PC it is 4 of
  the 8 Mediums, all from official-marketplace plugins (claude-security, security-guidance, semgrep and one more)
  that run commands through hooks by design. To decide later: whether hooks from a verified marketplace plugin
  should be Info, and how "verified" would be established offline.
- Fake app check (M5): verify the ChatGPT, Cursor and Windsurf publishers from real installs in beta;
  (HKLM Store packages: done in G1) Start menu tiles that are not .lnk files are not
  read; shell item ID lists are not decoded, so such shortcuts are reported as not checked.
- M7 (owner-dependent, not started): signing (Store or Azure Artifact Signing), Store and winget submission,
  the Windows SDK licence confirmation for the CsWin32 metadata packages (section 20), and the privacy page review
  against docs/privacy-facts.md.
- "Open file location": done in M6c (section 19).
- Done in F2 and F3 (section 22): the `CC-LOCK-BYPASS` wording for a user-scope switch, and `disableAutoMode` read at
  the top level as well as under `permissions`.
- Permissions tab per project (Advisor, 2026-10-10): v1.1. The desktop scan reads user and admin settings only, so
  the tab shows those; a project picker would show each project's effective rules and mode.
- Built-in start mode (found 2026-10-10 checking F5 against https://code.claude.com/docs/en/permission-modes): with
  no `defaultMode`, terminal and VS Code sessions start in **auto** on v2.1.283 and later (Manual when `disableAutoMode`
  is set; plan-dependent before). Decided (Advisor, 2026-10-10) and done: `ClaudePosture` reports the built-in start
  mode (`auto`, `default` when auto mode is off, or `auto or default` when the version is unknown or older), marks it
  `modeIsBuiltIn`, and gives it the same approval level as an explicit auto mode in the report text. No finding is ever
  raised for an unset mode (Anthropic's default is not a misconfiguration), and the rating does not change. Per the same
  page, `auto` in a project file now falls back to the built-in start mode, and an ignored project `bypassPermissions`
  to Manual, instead of the user's own `defaultMode`. The Permissions tab uses the same posture.
- Found in F1, fixed in F2: duplicate keys inside nested objects (for example a second `defaultMode` inside
  `permissions`) are now reported as `CC-DUPLICATE-KEY`.
