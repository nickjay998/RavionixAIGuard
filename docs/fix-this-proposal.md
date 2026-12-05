# "Fix this": a proposal for the owner

Status: proposal, nothing built. Version 2, written 2026-10-10 on `docs/fix-this-v2`. It replaces version 1
(merged in 3e549f7), which got two things wrong about how Claude Code reads settings. Every Claude Code fact
below was checked against the live docs on 2026-10-10, and the page is cited next to it.

## The question

Brief promise 3 says the app "never changes any setting by itself. It explains, suggests and opens the file
location; the user decides." Today it does exactly that (design note §18, §19). The repo is stricter than the
brief: CLAUDE.md says "Never write to any file the scanner inspects", and the README and `docs/privacy-facts.md`
say nothing is changed. A fix button breaks all three, so this is the owner's call. Only the owner can edit
CLAUDE.md.

The proposal has three parts:

- **A. One-click fixes** for four findings, each changing one value in a Claude Code settings file.
- **B. An opt-in hardening profile** that only adds lines to the user's own settings file.
- **C. Guided fixes** for everything else: exact steps the user carries out, and nothing written by us.

## What changed since version 1

1. **Plugins.** `enabledPlugins` is resolved local over project over user, so writing `false` in
   `~/.claude/settings.json` does nothing if a project or local file says `true`
   (https://code.claude.com/docs/en/discover-plugins, "Choose an install scope"). The fix now writes at the
   scope that wins (see A3).
2. **Bypass mode.** Since Claude Code v2.1.257, `defaultMode` values `auto` and `bypassPermissions` "don't take
   effect from project or local settings" (https://code.claude.com/docs/en/settings, "The file can't set that
   value"). So the one-click fix is user scope only. The M1 rules already split this case: in project or local
   scope it's `CC-MODE-BYPASS-PROJECT-IGNORED` (Medium) on 2.1.257 or later, and High only when the version is
   older or unknown (`ClaudeRules.Mode`). Those get a guided fix, not a write.
3. **Skip-danger prompt.** `skipDangerousModePermissionPrompt` applies in user, local or managed scope only
   (https://code.claude.com/docs/en/settings-reference, settings index). The fix is now a value swap to
   `false`, not a key removal.

## A. One-click fixes

| # | Finding | The fix | What is written, where |
|---|---|---|---|
| A1 | `CC-MODE-BYPASS` (user scope only) | Prompts come back | `permissions.defaultMode`: `"bypassPermissions"` becomes `"default"` in `~/.claude/settings.json` |
| A2 | `CC-SKIP-DANGER-PROMPT` (user or local) | The warning before bypass mode comes back | `skipDangerousModePermissionPrompt`: `true` becomes `false` in the file it was found in |
| A3 | `CC-HOOK-PLUGIN`, add-on findings from a plugin | Turn the plugin off without uninstalling it | `enabledPlugins["<plugin>@<marketplace>"]` at the winning scope, see below |
| A4 | `MCP-PROJECT`, `MCP-PROJECT-AUTO` | Stop one `.mcp.json` server loading for this user | Add its name to `disabledMcpjsonServers` in `<project>\.claude\settings.local.json` |

**A3, which file wins.** The rule follows what Claude Code's own commands do:

- If the plugin is listed in the project's `.claude/settings.local.json`, change that entry to `false` (a swap).
- If the highest listing is the shared `.claude/settings.json`, don't touch the shared file. Insert
  `false` into `.claude/settings.local.json`. That's what Claude Code's own "Disable for me" does: "Claude Code
  writes `false` for the plugin in your `.claude/settings.local.json` and leaves it installed for the project"
  (https://code.claude.com/docs/en/discover-plugins, "Uninstall a plugin the project enables").
- If it's listed only in `~/.claude/settings.json` (a user-level plugin with no project listing), swap that
  entry to `false`. The confirm dialog says it is then off in every project, unless a project's own settings
  turn it back on there. `claude plugin disable` does the same: it acts "on the most specific scope whose
  settings already list the plugin" (same page, "Manage plugins from your shell").
- If the plugin is required by managed settings, or synced from claude.ai and required by the organisation, offer
  no fix. Claude Code doesn't let the user turn those off either.

**A4 is an insert, not a swap.** Claude Code honours a `disabledMcpjsonServers` entry "in any settings file"
(https://code.claude.com/docs/en/mcp), and the key applies from any file (settings-reference index). Writing it
to `settings.local.json` keeps the shared `.mcp.json` untouched. The safe-insert design below covers adding the
name to an existing array or adding the key. **Creating `settings.local.json` when it doesn't exist is v1.1.**
When Claude Code creates that file it also sets git to ignore it, and if we created it, it could end up
committed. Until then, a project with no local file gets the guided fix (C), which is `/mcp` toggle off.

On the reference PC (9 Medium today), part A would offer a fix for 5 of the 9: the four plugin-hook items and
the skip-danger prompt.

## B. Hardening profile (opt-in, additive only)

A single "Harden my Claude Code settings" action. It only adds entries to `~/.claude/settings.json`, never
removes or changes anything already there, and shows the exact lines before writing. Undo removes exactly the
entries it added.

| Entry | Effect | Source |
|---|---|---|
| `permissions.disableBypassPermissionsMode: "disable"` | Bypass mode can't be entered. "A user can set it in their own settings to lock themselves out of bypass mode." | https://code.claude.com/docs/en/permissions |
| `permissions.deny`: `Read(~/.ssh/**)`, `Read(~/.aws/**)`, `Read(//**/.env)` | Claude's file tools can't read SSH keys, AWS credentials or any `.env` on any drive. On Windows "paths are normalized to POSIX form", and `//**/.env` matches across all drives | https://code.claude.com/docs/en/permissions, "Read and Edit" |
| optional `disableSkillShellExecution: true` | Skills and custom commands can't run inline shell. Off by default because it breaks some legitimate skills | settings-reference index, scope "Any file" |
| optional `deniedMcpServers` entries | Block named servers. The semantics outside managed settings need checking on https://code.claude.com/docs/en/managed-mcp before it's built | settings-reference index, scope "Any file" |

Why deny rules are the right tool here: "deny rules from any scope are evaluated before allow rules", and "an
allow rule can't carve an exception out of a deny rule" (https://code.claude.com/docs/en/permissions). A
user-level deny therefore neutralises a broad allow rule in any project without deleting it. That's a much safer
write than removing someone's allow rules.

Limits the dialog must state: deny rules cover Claude's file tools, and a Bash rule "isn't a security boundary
around the program" (same page). So `cat ~/.ssh/id_rsa` through a shell is not stopped by these lines.

**Left out: `disableAutoMode`.** The docs disagree on where it lives. The permissions page says
`permissions.disableAutoMode`, while the settings-reference index lists only a top-level `disableAutoMode`. Our
parser currently reads it under `permissions` only (`ClaudeSettingsParser`), which may be a scanner gap of its
own. I've recorded it as an open item. It stays out of the profile until confirmed.

Two scanner follow-ups would land with B. First, `Locks.From` already counts `disableBypassPermissionsMode`
from any scope, but the `CC-LOCK-BYPASS` text says "Managed policy disables…", which would be wrong once a user
sets it. Second, the re-scan should show the profile as present (Info), so the user sees it took effect.

## How a write happens (A and B)

The rule: change or add the bytes of the target value and leave every other byte of the file as it was.

- **Swap (A1, A2, A3 swap cases).** Find the value's token offsets with `Utf8JsonReader` and replace only those
  bytes. Formatting, key order, BOM, line endings and unknown keys are left alone.
- **Insert (A3 into local, A4, B).** One engine handles three cases:
  - append an element before an existing array's closing `]`;
  - add a member before an existing object's closing `}`;
  - add a missing parent object (`"permissions": { … }`) to the root object.

  Indentation and the newline style are copied from the nearest existing sibling. A comma goes in only when the
  container isn't empty. The engine never reorders anything or reformats what's already there. If the user's
  file doesn't exist, B creates `~/.claude/settings.json` with `FileMode.CreateNew`, which fails rather than
  overwriting a file that appears in the meantime. Project files are never created in v1 (see A4).
- **Refuse when in doubt.** No fix is offered if:
  - the file had any parser finding (syntax, duplicate key, hidden characters, oversized, truncated);
  - it or a folder above it is a reparse point;
  - it's read-only or managed scope;
  - its SHA-256 differs from the hash the scan recorded.

  The writer re-reads the file through `SafeFileReader` and compares before doing anything.
- **Verify before replacing.** Parse the new bytes with `ClaudeSettingsParser`. The target finding must be gone
  (or, for B, the entries present), and no new parser finding may appear. If either check fails, nothing is written.
- **Atomic replace.** Write the new bytes to a temp file in the same folder (`settings.json.aiguard-tmp`), flush
  it, then `File.Replace(temp, target, null)`. This keeps the target's ACL and attributes. Leftover temp files are
  removed on the next start.
- **File in use.** If Claude Code holds the file and `File.Replace` hits a sharing violation, delete the temp
  file, write nothing, and show "Claude Code is using this file. Close Claude Code and try again." There are no
  retries in a loop.
- **One fix, one click.** There is no "fix all". The confirm dialog shows the file, the key, old and new value
  (masked by the report's rules), and that open sessions may need a restart. It also warns if a Claude Code
  process is in the running snapshot.
- **Where the code lives.** A new `Ravionix.AIGuard.Fix` assembly, referenced only by Desktop, like
  `Native.Shell`. Core stays read-only, and the CLI gets no fix command. An architecture test pins this as the
  only assembly that may call file-writing APIs on a scanned path.

## Backup and undo

Copying the whole file before editing is out. Settings files often hold secrets in `env` blocks, and a copy
would write a full secret somewhere new, which breaks hard rule 2. Undo works from a journal that holds only
the edit:

- One record per fix in `%LOCALAPPDATA%\RavionixAIGuard\fixes.json`. It holds the time (from `TimeProvider`),
  file path, rule id, JSON pointer, kind (swap or insert), old and new value or the exact inserted bytes, and the
  file's SHA-256 before and after.
- Stored values are things like `"bypassPermissions"`, `true`, a plugin id, a server name or a deny rule, never
  secrets. Every one still passes `SecretDetector` first, and a fix whose value trips it isn't offered. The
  journal joins the canary test that searches every output for planted keys.
- **Undo, when the file is unchanged since the fix** (hash equals "after"): apply the exact reverse, which is
  swap back or cut the inserted bytes.
- **Undo after the file has changed:** for an insert, remove each added entry that is still present exactly as
  written, and report any that aren't. For a swap, refuse, show the line to change by hand, and offer Open file
  location. Hand edits are never overwritten.
- Undo survives restarts. Under MSIX the journal is deleted with the app, which the uninstall note should say.

## C. Guided fixes for everything else

Each guided fix has the same shape: numbered steps, the exact edit or command in a read-only box with Copy,
Open file location, and "Re-scan to confirm". The app writes nothing and starts nothing.

- **Project or local bypass and auto mode** (`CC-MODE-BYPASS-PROJECT-IGNORED`, `CC-MODE-AUTO-PROJECT`): delete the
  dead line, or ask the repository's owner why it's there. If the version is unknown or older than 2.1.257
  (High), the first step is "update Claude Code".
- **Secrets** (`CC-ENV-SECRET`, `MCP-PLAINTEXT-*`, `ADD-CREDENTIAL-PATH`):
  1. Rotate the key at the provider. The provider's key page is shown as plain text, not a link, and nothing is
     fetched.
  2. Replace the value with a reference. In `.mcp.json`, use `${VAR}`, which works in `command`, `args`, `env`,
     `url` and `headers` (https://code.claude.com/docs/en/mcp).
  3. Set the variable in the user's environment.
- **MCP servers in `~/.claude.json`** (user and local scope live there, https://code.claude.com/docs/en/mcp):
  either toggle the server off in `/mcp`, which "stop[s] Claude Code from connecting to it without losing its
  configuration", or run `claude mcp remove <name> --scope user`. We never write that file, because most of it
  is on the never-read list.
- **Fake apps** (`FAKE-*`): uninstall in Settings, Apps, Installed apps. Opening `ms-settings:appsfeatures`
  directly would need a URI launch (`ShellExecuteW` or `Windows.System.Launcher`). Neither is on the shell
  allow-list, and `SHOpenFolderAndSelectItems` can't open a URI. **That needs Advisor approval**, so v1 shows the
  path as text plus Open file location on the install folder.
- **Skills** (`ADD-DOWNLOAD-EXEC`, `ADD-KNOWN-INSTALLER` and others): guided in v1. In v1.1, a Defender-style
  quarantine with restore for hand-added skills under `~/.claude/skills`. It moves the folder on the same
  volume and refuses across volumes. Plugin skills are handled by A3.
- **Hooks and allow rules** (`CC-HOOK-USER`, `CC-HOOK-PROJECT`, `CC-RULE-ALLOW`): guided. Part B's deny rules
  cover the risky allow rules without deleting them.
- **Other agents** (Claude Desktop, Cursor, VS Code, Codex and the rest): show-the-change only. A packaged MSIX
  app's writes under `%APPDATA%` may be virtualised, so a fix could look applied and change nothing. That has to
  be tested on the packaged build first.
- **Never fixable:** managed settings, policy registry values, `CC-LOCK-*` (the administrator's), and parser
  findings (`CC-FILE-*`, `CC-DUPLICATE-KEY`, `CC-HIDDEN-CHARS`). We don't write a file we couldn't read cleanly.

## New native API

Parts A and B need none. `FileStream`, `File.Replace` and `FileMode.CreateNew` are managed, and the reparse
checks reuse `SafeFileReader`. The only candidate is a URI launch for the fake-app settings page (C). It isn't
proposed for v1 and needs Advisor approval if it ever is.

## What changes in the public wording

- **ravionix.com/guard** already advertises "Fix this", but two lines don't match this design. "Only when you
  click. A backup is saved first." and "Put back the saved copy any time." both promise a full file copy, which
  we won't make. They should say the old value is saved first and Undo puts it back. The examples also mention
  "removing allowed commands or tool servers". Under this design that's guided, or neutralised by deny rules,
  not a one-click delete, so that line needs adjusting too. "Never changes a setting for you. You decide." and
  "If a change isn't safe, it changes nothing." stay true.
- **ravionix.com/legal/privacy**: "works offline. It doesn't send us anything." stays true. It makes no read-only
  claim, but it should list the fix journal as data kept on the PC.
- **Brief promise 3**: "never changes any setting by itself" should say how fixes work, for example "only when
  you click, one change at a time, with Undo". This is the owner's wording.
- **CLAUDE.md hard rule** "Never write to any file the scanner inspects": it needs an exception for a
  user-confirmed fix through the Fix assembly. This is an owner edit.
- **README** "It is read-only: nothing in it changes a setting" changes. The Desktop status line "The scan only
  reads files and changes nothing" stays, because it describes the scan.
- **`docs/privacy-facts.md`** (generated) gains the journal and the list of files the app may change when the
  user presses Fix.
- **MSIX description** "A local, read-only scan…" becomes "A local scan… with fixes you approve".
- **Design note** §4 ("we never apply it") and §18 ("No Fix this") get a section recording the decision.

## Owner decisions

1. Go ahead with A (four one-click fixes, A4 only into an existing local file) and B (the hardening profile), with
   everything else guided as in C?
2. Change the /guard page's "backup saved first" and "saved copy" lines to "the old value is saved; Undo puts it
   back"?
3. The new wording for brief promise 3 and the CLAUDE.md write rule (your edit)?
