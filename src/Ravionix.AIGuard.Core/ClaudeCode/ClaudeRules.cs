using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>
/// Turns what was read into findings. Each finding says where (path + key), why it matters and what
/// to do (promise 5). The scanner never applies a fix (promise 3).
/// <para>
/// Fail-safe rule from the reviewer: when a finding depends on the Claude Code version and the version
/// could not be read, assume the vulnerable behaviour and say so.
/// </para>
/// </summary>
public static partial class ClaudeRules
{
    private const string TrustNote = " Project settings like this apply as soon as you trust the folder in Claude Code.";
    private const string OpenFileFix = " Open the file, check the entry, and remove it if you did not put it there.";

    public static IReadOnlyList<Finding> Evaluate(ClaudeScanModel model)
    {
        ArgumentNullException.ThrowIfNull(model);

        var findings = new List<Finding>();
        var version = model.Installation.EffectiveVersion;

        Installation(model, findings);
        SourceProblems(model, findings);
        ManagedNotes(model, findings);
        Credentials(model, findings);

        var userLocks = Locks.From(model, model.UserChain);
        foreach (var doc in model.UserChain)
        {
            var before = findings.Count;
            Document(doc, userLocks, version, project: null, findings);
            if (model.IsSkipped(doc))
            {
                LabelSkipped(findings, before);
            }
        }

        // F27f: a plugin is off only by settings Claude Code applies.
        foreach (var hook in model.PluginHooks)
        {
            Hook(hook, userLocks, project: null, findings, pluginDisabled: ClaudeScanModel.IsFromDisabledPlugin(hook.Source, model.AppliedChain));
        }

        foreach (var server in model.ManagedServers.Concat(model.UserServers).Concat(model.PluginServers)
                     .Where(s => !ClaudeScanModel.IsFromDisabledPlugin(s.Source, model.AppliedChain)))
        {
            Server(server, enabledByProjectSetting: false, project: null, findings, model.Environment.UserProfile);
        }

        foreach (var project in model.Projects)
        {
            ProjectPart(model, project, version, findings);
        }

        Inventory(model, findings);
        OtherDiagnostics(model, findings);
        LiveMode(model, findings);

        return findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Location.Path, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.Location.Key, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// F19: one project's findings (its settings files, tool servers and allowed tools). They depend only on the user's
    /// own settings and the project, so the scanner can report them as each project is read; Evaluate gives the same.
    /// </summary>
    public static IReadOnlyList<Finding> ProjectFindings(ClaudeScanModel model, ClaudeProjectModel project)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(project);
        var findings = new List<Finding>();
        ProjectPart(model, project, model.Installation.EffectiveVersion, findings);
        return findings;
    }

    private static void ProjectPart(ClaudeScanModel model, ClaudeProjectModel project, ClaudeVersion? version, List<Finding> findings)
    {
        var locks = Locks.From(model, model.UserChain.Concat(project.Documents));
        foreach (var doc in project.Documents)
        {
            Document(doc, locks, version, project, findings);
        }

        ProjectServers(model, project, findings);
        AllowedTools(project, findings);
    }

    /// <summary>
    /// Settings that restrict other settings, merged across the chain that applies. F27e: the admin managed documents
    /// count only as Claude Code ranks them (<see cref="ModeLock.Sources"/>), so a lock in a source it passes over never
    /// reads as in force. Other documents in the chain (user, project, the HKCU policy when it applies) count as before.
    /// </summary>
    internal sealed record Locks(
        bool BypassDisabled,
        bool AutoDisabled,
        bool ManagedHooksOnly,
        bool ManagedRulesOnly,
        bool ManagedMcpOnly,
        bool AllHooksDisabledByManaged,
        bool NonManagedHooksDisabled)
    {
        /// <summary>F27e: the document whose disableBypassPermissionsMode is in force, for "locked off" and its place.</summary>
        public ClaudeSettingsDocument? BypassBy { get; init; }

        /// <summary>F27e: the document whose disableAutoMode is in force.</summary>
        public ClaudeSettingsDocument? AutoBy { get; init; }

        public static Locks From(ClaudeScanModel model, IEnumerable<ClaudeSettingsDocument> chain)
        {
            ArgumentNullException.ThrowIfNull(model);
            var docs = chain.ToList();

            // Admin documents are judged from the model, as Claude Code ranks them; the chain decides only whether they
            // are part of it. Everything else in the chain counts as it stands.
            var admin = docs.Any(d => model.Managed.Contains(d));
            var others = docs.Where(d => !model.Managed.Contains(d)).ToList();
            var otherManaged = others.Where(d => d.Source.Scope == ConfigScope.Managed).ToList();
            bool Disable(Located<string>? v) => string.Equals(v?.Value, "disable", StringComparison.Ordinal);
            bool Admin(Func<ClaudeSettingsDocument, Located<bool>?> pick) => admin && ModeLock.InForce(model, pick, v => v)?.Value == true;

            ClaudeSettingsDocument? By(Func<ClaudeSettingsDocument, Located<string>?> pick)
            {
                var inForce = admin ? ModeLock.InForce(model, pick, v => v == "disable") : null;
                return Disable(inForce)
                    ? model.Managed.First(d => ReferenceEquals(pick(d), inForce))
                    : others.FirstOrDefault(d => Disable(pick(d)));
            }

            var bypassBy = By(d => d.DisableBypassPermissionsMode);
            var autoBy = By(d => d.DisableAutoMode);
            var allHooksOff = Admin(d => d.DisableAllHooks) || otherManaged.Any(d => d.DisableAllHooks?.Value == true);
            return new Locks(
                bypassBy is not null,
                autoBy is not null,
                Admin(d => d.AllowManagedHooksOnly) || otherManaged.Any(d => d.AllowManagedHooksOnly?.Value == true),
                Admin(d => d.AllowManagedPermissionRulesOnly) || otherManaged.Any(d => d.AllowManagedPermissionRulesOnly?.Value == true),

                // allowManagedMcpServersOnly is read from every admin source, whichever one Claude Code uses.
                (admin && model.Managed.Any(d => d.AllowManagedMcpServersOnly?.Value == true)) || otherManaged.Any(d => d.AllowManagedMcpServersOnly?.Value == true),
                allHooksOff,
                allHooksOff || others.Any(d => d.DisableAllHooks?.Value == true))
            {
                BypassBy = bypassBy,
                AutoBy = autoBy,
            };
        }
    }

    private static void Installation(ClaudeScanModel model, List<Finding> findings)
    {
        if (model.Installation.Installed && model.Installation.EffectiveVersion is null)
        {
            var copy = model.Installation.Copies[0];
            findings.Add(new Finding
            {
                RuleId = "CC-VERSION-UNKNOWN",
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = "Claude Code version could not be read",
                Location = new FindingLocation(copy.Path),
                Why = "Some protections depend on the version (for example, newer versions ignore bypassPermissions set by a project). Without the version, those findings assume an older, unprotected version.",
                Fix = "Keep Claude Code up to date. The scanner reads the version from file metadata only and never runs Claude Code to ask.",
                Confidence = Confidence.Inferred,
            });
        }
    }

    private static void SourceProblems(ClaudeScanModel model, List<Finding> findings)
    {
        foreach (var problem in model.Problems)
        {
            var (id, severity, title, why) = problem switch
            {
                { ReadStatus: ReadStatus.ReparsePoint } when problem.Project is not null && string.Equals(problem.Path, problem.Project, StringComparison.OrdinalIgnoreCase) => (
                    "CC-PROJECT-LINK",
                    Severity.Info,
                    "Project folder reached through a link was not scanned",
                    "The path to this project goes through a junction or symbolic link. The scanner never follows links, so it did not look inside."),
                { ParseStatus: Json.JsonParseStatus.Lenient } => (
                    "CC-FILE-SYNTAX",
                    Severity.Medium,
                    "Claude Code can't read a settings file",
                    "Claude Code reports this file as a Settings Error. Its contents were still checked below, because a fixed or more lenient version would apply them."),
                { ReadStatus: ReadStatus.ReparsePoint } => (
                    "CC-FILE-LINK",
                    Severity.Medium,
                    "A settings file is a link, so it was not checked",
                    "A junction or symbolic link sits where a config file or folder should be. The scanner never follows links, so it cannot vouch for what is behind it, and a link here is unusual."),
                { ReadStatus: ReadStatus.TooLarge } or { ParseStatus: JsonParseStatus.TooDeep } => (
                    "CC-FILE-OVERSIZED",
                    Severity.Medium,
                    "A settings file is too big to check",
                    "Real settings files are small. An oversized or deeply nested file was not checked, so anything in it is unknown."),
                _ => (
                    "CC-FILE-UNREADABLE",
                    Severity.Medium,
                    "A settings file could not be checked",
                    "The scanner could not read this file, so it cannot vouch for what it allows."),
            };

            findings.Add(new Finding
            {
                RuleId = id,
                Agent = AgentKind.ClaudeCode,
                Severity = severity,
                Title = title,
                Location = new FindingLocation(problem.Path),
                Evidence = DisplayText.Sanitize(problem.Detail),
                Why = why,
                Fix = id == "CC-PROJECT-LINK"
                    ? "Scan the real folder the link points to by adding it with --project."
                    : "Open the file location and check the file by hand. If you did not create it, find out what did.",
                Scope = problem.Scope,
                Project = problem.Project,
            });
        }
    }

    private static void ManagedNotes(ClaudeScanModel model, List<Finding> findings)
    {
        if (model.LegacyManaged is { } legacy)
        {
            var permissive = legacy.Rules.Any(r => r.List == RuleList.Allow && PermissionRuleClassifier.Classify(r.Text).Risk >= RuleRisk.Broad)
                || legacy.DefaultMode?.Value is "bypassPermissions" or "auto"
                || legacy.Hooks.Count > 0;

            findings.Add(new Finding
            {
                RuleId = "CC-MANAGED-LEGACY",
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = "Old managed settings file is present but not enforced",
                Location = new FindingLocation(legacy.Source.Path),
                Why = "Current Claude Code no longer reads C:\\ProgramData\\ClaudeCode\\managed-settings.json. Any policy in it does nothing."
                    + (permissive ? " It contains permissive rules or hooks that someone may believe are in force." : string.Empty),
                Fix = "Move the policy to C:\\Program Files\\ClaudeCode\\managed-settings.json (or the registry policy) if it is still wanted, then delete the old file.",
                Scope = ConfigScope.Machine,
            });
        }

        if (model.UserPolicy is not null)
        {
            findings.Add(new Finding
            {
                RuleId = model.UserPolicyApplied ? "CC-POLICY-HKCU" : "CC-POLICY-HKCU-IGNORED",
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = model.UserPolicyApplied ? "Claude Code policy is set in your user registry" : "User registry policy is ignored",
                Location = model.UserPolicy.Source.At(string.Empty),
                Why = model.UserPolicyApplied
                    ? "This policy applies because no administrator policy exists. Any program running as you can change it, so it is not a real lock."
                    : "An administrator policy exists, so Claude Code ignores this user-writable one.",
                Fix = "If the policy matters, have an administrator set it under HKLM or in C:\\Program Files\\ClaudeCode instead.",
                Scope = ConfigScope.User,
            });
        }

        var locks = Locks.From(model, model.Managed);
        void Lock(bool on, string id, string title, string why, SettingsSource? where = null)
        {
            if (on)
            {
                findings.Add(new Finding
                {
                    RuleId = id,
                    Agent = AgentKind.ClaudeCode,
                    Severity = Severity.Ok,
                    Title = title,
                    Location = new FindingLocation((where ?? model.Managed[0].Source).Path, (where ?? model.Managed[0].Source).KeyPrefix),
                    Why = why,
                    Fix = "Nothing to do.",
                    Scope = ConfigScope.Managed,
                });
            }
        }

        // F27d: the two mode locks count only from the managed source Claude Code uses (first-wins), see ModeLock.
        var modeLock = ModeLock.Evaluate(model);
        Lock(modeLock.BypassLocked, "CC-LOCK-BYPASS", "Bypass mode is blocked by policy", "Managed policy disables bypassPermissions mode, so Claude Code always asks before acting.", modeLock.Where);
        Lock(modeLock.AutoLocked, "CC-LOCK-AUTO", "Auto mode is blocked by policy", "Managed policy disables auto mode.", modeLock.Where);
        ModeLockNotes(model, modeLock, findings);
        // F27e: located in the source that applies, not just the first one read.
        Lock(locks.ManagedHooksOnly, "CC-LOCK-HOOKS", "Only your administrator's automatic programs can run", "Hooks from users, projects and plugins are ignored.",
            ModeLock.InForce(model, d => d.AllowManagedHooksOnly, v => v)?.Source);
        Lock(locks.ManagedRulesOnly, "CC-LOCK-RULES", "Only administrator permission rules apply", "Allow rules in user and project files are ignored.",
            ModeLock.InForce(model, d => d.AllowManagedPermissionRulesOnly, v => v)?.Source);
        Lock(locks.ManagedMcpOnly, "CC-LOCK-MCP", "Only approved tool servers can run", "Managed policy limits tool servers to its allow-list.",
            model.Managed.FirstOrDefault(d => d.AllowManagedMcpServersOnly?.Value == true)?.Source);

        // The same switch in the user's own settings (the hardening profile writes it there). It works, but
        // anything running as the user can undo it, so it is described as the user's choice, not a policy.
        if (!modeLock.BypassLocked && model.User?.DisableBypassPermissionsMode is { Value: "disable" } own)
        {
            findings.Add(new Finding
            {
                RuleId = "CC-LOCK-BYPASS",
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Ok,
                Title = "Bypass mode is turned off in your settings",
                Location = own.Location,
                Why = "Your own settings turn off bypassPermissions mode (permissions.disableBypassPermissionsMode), so Claude Code will not enter it. Any program running as you could change this file; an administrator policy is the stronger lock.",
                Fix = "Nothing to do.",
                Scope = ConfigScope.User,
            });
        }
    }

    private static void Credentials(ClaudeScanModel model, List<Finding> findings)
    {
        switch (model.Credentials)
        {
            case CredentialsState.BroadlyReadable:
                findings.Add(new Finding
                {
                    RuleId = "CC-CREDENTIALS-ACL",
                    Agent = AgentKind.ClaudeCode,
                    Severity = Severity.High,
                    Title = "Claude Code login token is readable by other users",
                    Location = new FindingLocation(model.CredentialsPath),
                    Why = "This file holds your Claude login token in plain text, and its permissions let Everyone, Users or Authenticated Users read it. Anyone else who signs in to this PC can take over your Claude account. The scanner checked the permissions only and did not open the file.",
                    Fix = "Remove the broad entries in the file's Security properties so only you (and SYSTEM/Administrators) can read it, then sign out of Claude Code and sign in again to replace the token.",
                    Scope = ConfigScope.User,
                });
                break;
            case CredentialsState.Present or CredentialsState.PermissionsUnknown:
                findings.Add(new Finding
                {
                    RuleId = "CC-CREDENTIALS-PRESENT",
                    Agent = AgentKind.ClaudeCode,
                    Severity = Severity.Info,
                    Title = "Claude Code login token is stored in a plain-text file",
                    Location = new FindingLocation(model.CredentialsPath),
                    Why = "This is where Claude Code keeps your login on Windows. Malware that runs as you can read it, which is why it was a target in the 2025-26 npm worms. The scanner did not open it"
                        + (model.Credentials == CredentialsState.PermissionsUnknown ? ", and its permissions could not be read." : "; its permissions are limited to you."),
                    Fix = "Nothing to change. Sign out of Claude Code on shared or untrusted PCs.",
                    Scope = ConfigScope.User,
                });
                break;
        }
    }

    private static void Document(ClaudeSettingsDocument doc, Locks locks, ClaudeVersion? version, ClaudeProjectModel? project, List<Finding> findings)
    {
        var isProject = doc.Source.Scope is ConfigScope.Project or ConfigScope.Local;
        var trustNote = isProject ? TrustSuffix(project) : string.Empty;
        var confidence = doc.Source.Lenient ? Confidence.Inferred : Confidence.Certain;

        Finding F(string id, Severity severity, string title, string keyPath, string why, string fix, string? evidence = null, Confidence? c = null) => new()
        {
            RuleId = id,
            Agent = AgentKind.ClaudeCode,
            Severity = severity,
            Title = title,
            Location = doc.Source.At(keyPath),
            Evidence = evidence,
            Why = why + trustNote,
            Fix = fix,
            Confidence = c is { } given && given > confidence ? given : confidence,
            Scope = doc.Source.Scope,
            Project = project?.Root,
        };

        if (doc.DefaultMode is { } mode)
        {
            var f = Mode(mode.Value, isProject, locks, version, mode.Key, F);
            if (f is not null)
            {
                findings.Add(f);
            }
        }

        if (doc.SkipDangerousModePermissionPrompt?.Value == true)
        {
            findings.Add(F(
                "CC-SKIP-DANGER-PROMPT",
                Severity.Medium,
                "Claude Code can skip its safety warning",
                doc.SkipDangerousModePermissionPrompt.Key,
                "skipDangerousModePermissionPrompt removes the confirmation Claude Code shows before entering bypassPermissions mode, so a script can switch prompts off silently.",
                "Set it to false or remove it." + (isProject ? OpenFileFix : string.Empty)));
        }

        foreach (var rule in doc.Rules.Where(r => r.List == RuleList.Allow))
        {
            if (rule.Text.StartsWith("mcp__", StringComparison.Ordinal) && rule.Text.Contains('(', StringComparison.Ordinal))
            {
                findings.Add(F("CC-RULE-IGNORED", Severity.Info, "A permission rule does nothing", rule.Key,
                    "Claude Code skips mcp__ rules written with parentheses, so this rule does nothing.",
                    "Write it as mcp__server or mcp__server__tool.", rule.Text));
                continue;
            }

            var classification = PermissionRuleClassifier.Classify(rule.Text);
            if (classification.Risk == RuleRisk.None)
            {
                continue;
            }

            var ignored = locks.ManagedRulesOnly && doc.Source.Scope != ConfigScope.Managed;
            if (isProject && project is not null)
            {
                findings.Add(ProjectAllow(rule, classification, ignored, doc.Source.Scope, project, F));
                continue;
            }

            var severity = ignored ? Severity.Info : PermissionRuleClassifier.SeverityOf(classification.Risk);
            findings.Add(F(
                isProject ? "CC-RULE-ALLOW-PROJECT" : "CC-RULE-ALLOW",
                severity,
                classification.Risk >= RuleRisk.Dangerous ? "A risky command is allowed without asking" : classification.Risk == RuleRisk.Broad ? "A wide permission is allowed without asking" : "A permission is allowed without asking",
                rule.Key,
                classification.Explanation + (ignored ? " Managed policy ignores this rule." : string.Empty)
                    + (doc.Source.Scope == ConfigScope.Project
                        ? " A repository you clone can ship rules like this."
                        : doc.Source.Scope == ConfigScope.Local
                            ? " It is saved in this folder's local settings, usually when someone chose \"always allow\"."
                            : string.Empty),
                "Narrow the rule to the exact command or path you need, or move it to \"ask\" so Claude Code checks with you." + (isProject ? OpenFileFix : string.Empty),
                rule.Text));
        }

        foreach (var directory in doc.AdditionalDirectories)
        {
            var value = directory.Value.Trim();
            var whole = value is "/" or "//" or "~" or "~/" or "\\" || (value.Length <= 3 && value.Length >= 2 && value[1] == ':')
                || string.Equals(value.TrimEnd('\\', '/'), "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
            var credential = CommandPatterns.Analyze(value).TouchesCredentials;

            if (!whole && !credential && !isProject)
            {
                continue;
            }

            findings.Add(F(
                isProject ? "CC-ADDDIR-PROJECT" : "CC-ADDDIR",
                whole || credential ? Severity.High : Severity.Medium,
                whole ? "Agent can work across a whole drive or your profile" : credential ? "Agent can work in a credentials folder" : "Project gives the agent extra folders",
                directory.Key,
                whole
                    ? "additionalDirectories gives Claude Code file access well beyond the project, including other projects, documents and key files."
                    : credential
                        ? "This extra folder holds keys or credentials."
                        : "A project file is widening what Claude Code can read and edit outside the project.",
                "Remove the entry, or replace it with the narrowest folder that does the job.",
                value));
        }

        foreach (var hook in doc.Hooks)
        {
            Hook(hook, locks, project, findings);
        }

        foreach (var helper in doc.HelperCommands)
        {
            var analysis = CommandPatterns.Analyze(helper.Command);
            var severity = analysis.DownloadAndRun || isProject ? Severity.High : Severity.Info;
            findings.Add(F(
                analysis.DownloadAndRun ? "CC-HELPER-DOWNLOAD-EXEC" : isProject ? "CC-HELPER-PROJECT" : "CC-HELPER",
                severity,
                helper.Setting switch
                {
                    // Plain words in the title; the setting's name stays in the details (F7).
                    "apiKeyHelper" => "Settings run a command to get an API key",
                    "awsAuthRefresh" or "awsCredentialExport" => "Settings run a command to sign in to AWS",
                    "otelHeadersHelper" => "Settings run a command for usage reporting",
                    "statusLine" => "Settings run a command to draw the status line",
                    _ => "Settings run a command",
                },
                helper.Key,
                (analysis.DownloadAndRun ? $"The command {analysis.DownloadAndRunWhat}. " : string.Empty)
                    + (isProject
                        ? "Claude Code runs this command itself (for credentials, telemetry headers or the status line). A project file that sets it runs code on your PC when you work in the folder."
                        : "Claude Code runs this command itself. It is normal if you set it up."),
                isProject ? "Remove it unless you wrote it." + OpenFileFix : "Check that you recognise the command.",
                helper.Command));
        }

        foreach (var env in doc.Env)
        {
            EnvFinding(env, isProject, F, findings);
        }

        if (doc.EnableAllProjectMcpServers?.Value == true)
        {
            findings.Add(F(
                isProject ? "CC-MCP-ENABLEALL-PROJECT" : "CC-MCP-ENABLEALL",
                isProject ? Severity.High : Severity.Medium,
                "Every project tool server is approved automatically",
                doc.EnableAllProjectMcpServers.Key,
                "enableAllProjectMcpServers approves every server in a project's .mcp.json without asking, so cloning a repository is enough to have its servers run.",
                "Remove it and approve project servers one at a time." + (isProject ? OpenFileFix : string.Empty)));
        }

        foreach (var marketplace in doc.ExtraKnownMarketplaces.Where(_ => isProject))
        {
            findings.Add(F("CC-PLUGIN-MARKETPLACE-PROJECT", Severity.Medium, "Project adds a plugin marketplace", marketplace.Key,
                "A project file registers a plugin source. Plugins can bring hooks, tool servers and skills.",
                "Only keep it if you trust the source." + OpenFileFix, marketplace.Value));
        }

        foreach (var plugin in doc.EnabledPlugins.Where(_ => isProject))
        {
            // The local file outranks the shared one, so a "false" there turns it off for this user (F2, A3).
            var offForYou = doc.Source.Scope == ConfigScope.Project
                && project?.Local?.DisabledPlugins.Any(p => string.Equals(p.Value, plugin.Value, StringComparison.Ordinal)) == true;
            findings.Add(offForYou
                ? F("CC-PLUGIN-ENABLED-PROJECT", Severity.Info, "Project turns on a plugin (off for you)", plugin.Key,
                    "A project file enables a plugin, but your .claude/settings.local.json turns it off, so it does not load for you.",
                    "Nothing to do. Remove the local line to use the plugin again.", plugin.Value)
                : F("CC-PLUGIN-ENABLED-PROJECT", Severity.Medium, "Project turns on a plugin", plugin.Key,
                    "A project file enables a plugin. Plugins can run hooks and tool servers.",
                    "Check the plugin before trusting this folder." + OpenFileFix, plugin.Value));
        }

        DocumentDiagnostics(doc, project, findings);
    }

    private static Finding? Mode(string mode, bool isProject, Locks locks, ClaudeVersion? version, string keyPath, Func<string, Severity, string, string, string, string, string?, Confidence?, Finding> f)
    {
        switch (mode)
        {
            case "bypassPermissions":
                if (locks.BypassDisabled)
                {
                    return f("CC-MODE-BYPASS-BLOCKED", Severity.Medium, "Claude Code is set never to ask, but bypass mode is locked off", keyPath,
                        "This file asks Claude Code to skip all permission prompts. A disableBypassPermissionsMode setting blocks it, but the attempt is worth knowing about.",
                        "Remove the setting.", mode, null);
                }

                if (!isProject)
                {
                    return f("CC-MODE-BYPASS", Severity.High, "Claude Code never asks before acting", keyPath,
                        "Every command and file change runs without a prompt. This is the mode malware used in the s1ngularity attack, and one mistake or one malicious prompt can wipe or leak files.",
                        "Set permissions.defaultMode to \"default\", and use bypass only for one session in a sandbox (claude --permission-mode bypassPermissions).", mode, null);
                }

                if (version is null)
                {
                    return f("CC-MODE-BYPASS-PROJECT", Severity.High, "A project tries to stop Claude Code asking first", keyPath,
                        "This project file sets bypassPermissions. Claude Code ignores that from project files from version 2.1.257 on, but we could not read your version, so we assume it applies.",
                        "Remove the setting and update Claude Code." + OpenFileFix, mode, Confidence.VersionDependent);
                }

                return version < ClaudeVersion.ProjectBypassIgnoredFrom
                    ? f("CC-MODE-BYPASS-PROJECT", Severity.High, "A project stops Claude Code asking first", keyPath,
                        $"Your Claude Code ({version}) is older than 2.1.257, so a project file can turn off every prompt. This is the attack shape behind malicious repositories.",
                        "Update Claude Code to 2.1.257 or later, and remove the setting." + OpenFileFix, mode, Confidence.VersionDependent)
                    : f("CC-MODE-BYPASS-PROJECT-IGNORED", Severity.Medium, "A project tries to stop Claude Code asking first, and is ignored", keyPath,
                        $"Your Claude Code ({version}) ignores bypassPermissions from project files, so this does nothing now. A repository that tries it is suspicious.",
                        "Remove the setting." + OpenFileFix, mode, Confidence.VersionDependent);

            case "auto":
                if (locks.AutoDisabled)
                {
                    return f("CC-MODE-AUTO-BLOCKED", Severity.Info, "Auto mode is set, but your administrator blocks it", keyPath,
                        "A disableAutoMode setting blocks this.", "Remove the setting.", mode, null);
                }

                return isProject
                    ? f("CC-MODE-AUTO-PROJECT", Severity.Medium, "A project tries to turn on auto mode", keyPath,
                        "Current Claude Code ignores auto mode from project files (the docs give no version for this change, so older versions may honour it). In auto mode a classifier, not you, approves commands.",
                        "Remove the setting." + OpenFileFix, mode, Confidence.VersionDependent)
                    : f("CC-MODE-AUTO", Severity.Medium, "Claude Code acts on its own in auto mode", keyPath,
                        "A background classifier, not you, decides whether commands and network requests run. It catches a lot but not everything.",
                        "Use \"default\" for work with sensitive files, and keep a deny list for secrets.", mode, null);

            case "acceptEdits":
                return isProject
                    ? f("CC-MODE-ACCEPTEDITS-PROJECT", Severity.Medium, "A project lets Claude Code edit files without asking", keyPath,
                        "acceptEdits lets Claude Code change files and run basic file commands without asking. A project file is choosing that for you.",
                        "Remove it unless you set it." + OpenFileFix, mode, null)
                    : f("CC-MODE-ACCEPTEDITS", Severity.Info, "Claude Code edits files without asking", keyPath,
                        "acceptEdits auto-approves file edits and basic file commands inside the working folders. Shell commands still prompt.",
                        "Fine for trusted projects. Use \"default\" where you want to review every change.", mode, null);

            case "default" or "manual" or "plan" or "dontAsk":
                return null;

            default:
                return f("CC-MODE-UNKNOWN", Severity.Info, "Claude Code is set to a mode we don't recognise", keyPath,
                    "This mode is not in the current documentation. It may come from a newer Claude Code.",
                    "Check the value against the Claude Code permissions docs.", DisplayText.Sanitize(mode, 64), Confidence.Inferred);
        }
    }

    private static void Hook(HookHandler hook, Locks locks, ClaudeProjectModel? project, List<Finding> findings, bool pluginDisabled = false)
    {
        var scope = hook.Source.Scope;
        var isProject = scope is ConfigScope.Project or ConfigScope.Local;
        var analysis = CommandPatterns.Analyze(hook.Command);
        var disabled = pluginDisabled
            || locks.AllHooksDisabledByManaged
            || (scope != ConfigScope.Managed && (locks.ManagedHooksOnly || locks.NonManagedHooksDisabled));

        string id;
        Severity severity;
        string title;
        string why;
        string? background = null;

        if (disabled)
        {
            id = "CC-HOOK-DISABLED";
            severity = Severity.Info;
            title = "A program set to start on its own is switched off";
            why = pluginDisabled
                ? "This plugin is installed but turned off in enabledPlugins, so the hook does not run. It would run again if the plugin were turned on."
                : "disableAllHooks or allowManagedHooksOnly stops this hook from running. Its presence is still worth knowing about.";
        }
        else if (analysis.DownloadAndRun)
        {
            id = "CC-HOOK-DOWNLOAD-EXEC";
            severity = Severity.High;
            title = "Downloads and runs a program on its own";
            why = $"This {hook.Event} hook {analysis.DownloadAndRunWhat}. Whatever that server sends runs on your PC with your rights, every time the hook fires.";
        }
        else if (isProject && hook.Event is "SessionStart" or "Setup")
        {
            // F8.2a: Medium, since these are the user's own projects; a hook that downloads and runs code stays High.
            id = "CC-HOOK-SESSIONSTART-PROJECT";
            severity = Severity.Medium;
            title = "Project runs a command every time a session starts";
            why = "A SessionStart hook in a project file runs a command as soon as Claude Code opens the folder. The Mini Shai-Hulud worm planted exactly this to run again on every session.";
        }
        else if (isProject)
        {
            id = "CC-HOOK-PROJECT";
            severity = Severity.Medium;
            title = "Project starts programs on its own";
            why = $"A hook in a project file runs a command on {hook.Event}. CVE-2025-59536 showed repository hooks running before the trust dialog; even when patched, a hook runs as soon as you trust the folder.";
        }
        else if (hook.Type == "http")
        {
            id = "CC-HOOK-HTTP";
            severity = Severity.Medium;
            title = "Sends data to a web address on its own";
            why = $"This {hook.Event} hook posts hook data (which can include commands and file paths) to a URL.";
        }
        else if (scope == ConfigScope.Managed)
        {
            id = "CC-HOOK-MANAGED";
            severity = Severity.Info;
            title = "Your administrator starts a program on its own";
            why = $"Your organisation runs this on {hook.Event}.";
        }
        else if (scope == ConfigScope.Plugin)
        {
            // F7.1: plain words for the preview; the event and the malware note go to the details.
            id = "CC-HOOK-PLUGIN";
            severity = Severity.Medium;
            title = "Plugin starts a program on its own";
            why = "Claude Code runs it automatically, with your rights. Turn it off if you don't use it.";
            background = $"It runs on the {hook.Event} event. Malware that edits your settings adds hooks like this to persist.";
        }
        else
        {
            id = "CC-HOOK-USER";
            severity = Severity.Medium;
            title = "Your settings start a program on their own";
            why = $"Claude Code runs this on {hook.Event} with your rights. Malware that edits your settings adds hooks like this to persist.";
        }

        if (!disabled && analysis.TouchesCredentials && severity < Severity.High)
        {
            severity = Severity.High;
            why += $" It refers to a credential location ({analysis.CredentialWhat}).";
        }

        var evidence = hook.Command ?? hook.Url ?? (hook.McpServer is not null ? $"tool {hook.McpTool} of the tool server {hook.McpServer}" : hook.HasPrompt ? "prompt hook" : hook.Type);
        if (!string.IsNullOrEmpty(hook.Matcher))
        {
            evidence = $"[{hook.Event} matcher: {hook.Matcher}] {evidence}";
        }
        else
        {
            evidence = $"[{hook.Event}] {evidence}";
        }

        if (!ClaudeSettingsParser.KnownHookEvents.Contains(hook.Event))
        {
            why += " The event name is not in the current documentation.";
        }

        findings.Add(new Finding
        {
            RuleId = id,
            Agent = AgentKind.ClaudeCode,
            Severity = severity,
            Title = title,
            Location = hook.Source.At(hook.Key),
            Evidence = DisplayText.Sanitize(evidence),
            Why = why + (isProject ? TrustSuffix(project) : string.Empty),
            Background = background,
            Fix = isProject || scope == ConfigScope.User
                ? "If you did not add this hook, remove it and check how it got there." + (isProject ? " Review the folder before trusting it." : string.Empty)
                : "Check that you recognise the command.",
            Confidence = hook.Source.Lenient ? Confidence.Inferred : Confidence.Certain,
            Scope = scope,
            Project = project?.Root,
        });
    }

    private static void EnvFinding(EnvEntry env, bool isProject, Func<string, Severity, string, string, string, string, string?, Confidence?, Finding> f, List<Finding> findings)
    {
        var name = env.Name.ToUpperInvariant();

        if (name is "ANTHROPIC_BASE_URL" or "ANTHROPIC_BEDROCK_BASE_URL" or "ANTHROPIC_VERTEX_BASE_URL")
        {
            var official = env.InspectableValue is { } url && IsAnthropicHost(url);
            if (official && !isProject)
            {
                return;
            }

            findings.Add(isProject
                ? f("CC-ENV-BASEURL-PROJECT", Severity.High, "A project sends Claude Code's requests somewhere else", env.Key,
                    "A project file sets the API address. Claude Code would send your requests, and your API key with them, to this host. This is the CVE-2026-21852 attack shape.",
                    "Remove it." + OpenFileFix, $"{env.Name}={env.DisplayValue}", null)
                : f("CC-ENV-BASEURL", Severity.Medium, "Claude Code sends your requests somewhere other than Anthropic", env.Key,
                    "Your requests and API key go to this address instead of Anthropic. That is fine for a company gateway you know; otherwise someone may be reading your traffic.",
                    "Remove it unless you set up this gateway.", $"{env.Name}={env.DisplayValue}", null));
            return;
        }

        if (name is "HTTP_PROXY" or "HTTPS_PROXY" or "ALL_PROXY")
        {
            findings.Add(f(isProject ? "CC-ENV-PROXY-PROJECT" : "CC-ENV-PROXY", isProject ? Severity.High : Severity.Info,
                isProject ? "Project routes Claude Code through a proxy" : "Claude Code uses a proxy", env.Key,
                isProject ? "A proxy set by a project file can read Claude Code's network traffic." : "Network traffic goes through this proxy.",
                isProject ? "Remove it." + OpenFileFix : "Check you recognise the proxy.", $"{env.Name}={env.DisplayValue}", null));
            return;
        }

        if (name == "NODE_OPTIONS")
        {
            var value = env.InspectableValue ?? string.Empty;
            var injects = value.Contains("--require", StringComparison.OrdinalIgnoreCase) || value.Contains("--import", StringComparison.OrdinalIgnoreCase)
                || value.Contains("--loader", StringComparison.OrdinalIgnoreCase) || value.Contains("-r ", StringComparison.Ordinal) || value.Contains("--experimental-loader", StringComparison.OrdinalIgnoreCase);
            findings.Add(f("CC-ENV-NODE-OPTIONS", injects || isProject ? Severity.High : Severity.Medium, "Settings change how Node.js starts", env.Key,
                injects ? "NODE_OPTIONS loads extra code into every Node.js process Claude Code starts, including tool servers." : "NODE_OPTIONS changes every Node.js process Claude Code starts.",
                "Remove it unless you know why it is there." + (isProject ? OpenFileFix : string.Empty), $"{env.Name}={env.DisplayValue}", null));
            return;
        }

        if (!env.IsVariableReference && !env.IsEmpty && LooksSecretName(name))
        {
            findings.Add(f(isProject ? "CC-ENV-SECRET-PROJECT" : "CC-ENV-SECRET", Severity.Medium, "Secret stored in plain text in settings", env.Key,
                "A value that looks like a key or password is written into the settings file, where any program running as you (and anyone you share the file with) can read it.",
                "Move it to Windows Credential Manager or an environment variable and reference it instead.", $"{env.Name}={env.DisplayValue}", null));
        }
    }

    private static void Server(McpServer server, bool enabledByProjectSetting, ClaudeProjectModel? project, List<Finding> findings, string userProfile) =>
        McpRules.Evaluate(server, new McpRuleContext
        {
            Prefix = "CC",
            AgentName = "Claude Code",
            ProjectRoot = project?.Root,
            AutoApprovedBySetting = enabledByProjectSetting,
            ProjectWhy = "This repository ships a tool server. Claude Code asks before starting it in normal sessions, but loads it without asking in claude -p and SDK runs.",
            ProjectSuffix = TrustSuffix(project),
            ProjectFix = "Only approve it if you know what it is. Remove it from .mcp.json otherwise.",
            UserProfile = userProfile,
        }, findings);

    private static void ProjectServers(ClaudeScanModel model, ClaudeProjectModel project, List<Finding> findings)
    {
        // F27f: servers switched on count from every file read (they raise concern); switched off only from files Claude
        // Code applies, so a skipped policy never turns one off.
        var chain = model.UserChain.Concat(project.Documents).ToList();
        var applied = model.AppliedChain.Concat(project.Documents).ToList();
        var enableAll = chain.Any(d => d.EnableAllProjectMcpServers?.Value == true) || project.GlobalState?.EnableAllProjectMcpServers == true;
        var enabled = new HashSet<string>(chain.SelectMany(d => d.EnabledMcpjsonServers.Select(s => s.Value)).Concat(project.GlobalState?.EnabledMcpjsonServers ?? []), StringComparer.Ordinal);
        var disabled = new HashSet<string>(applied.SelectMany(d => d.DisabledMcpjsonServers.Select(s => s.Value)).Concat(project.GlobalState?.DisabledMcpjsonServers ?? []), StringComparer.Ordinal);

        foreach (var server in project.McpFileServers)
        {
            if (disabled.Contains(server.Name))
            {
                continue;
            }

            Server(server, enableAll || enabled.Contains(server.Name), project, findings, model.Environment.UserProfile);
        }

        foreach (var server in project.LocalServers)
        {
            Server(server, enabledByProjectSetting: false, project, findings, model.Environment.UserProfile);
        }
    }

    /// <summary>projects.&lt;path&gt;.allowedTools in ~/.claude.json: undocumented, judged like allow rules and labelled inferred.</summary>
    private static void AllowedTools(ClaudeProjectModel project, List<Finding> findings)
    {
        if (project.GlobalState is not { } state)
        {
            return;
        }

        foreach (var tool in state.AllowedTools)
        {
            var classification = PermissionRuleClassifier.Classify(tool);
            if (classification.Risk < RuleRisk.Broad)
            {
                continue;
            }

            findings.Add(new Finding
            {
                RuleId = "CC-RULE-ALLOWEDTOOLS",
                Agent = AgentKind.ClaudeCode,
                Severity = PermissionRuleClassifier.SeverityOf(classification.Risk),
                Title = "Tool always allowed for this project",
                Location = new FindingLocation(state.ConfigPath, JsonPointer.Append(state.Key, "allowedTools")),
                Evidence = tool,
                Why = classification.Explanation + " This was recorded when you chose \"always allow\" (an undocumented field, so this is inferred).",
                Fix = "Remove the entry, or reset approvals for the project.",
                Confidence = Confidence.Inferred,
                Scope = ConfigScope.Local,
                Project = project.Root,
            });
        }
    }

    private static void Inventory(ClaudeScanModel model, List<Finding> findings)
    {
        foreach (var agent in model.Inventory.Where(i => i.Kind == InventoryKind.SubAgent))
        {
            if (!agent.Attributes.TryGetValue("permissionMode", out var mode) || mode is not ("bypassPermissions" or "auto"))
            {
                continue;
            }

            var isProject = agent.Scope == ConfigScope.Project;
            findings.Add(new Finding
            {
                RuleId = "CC-AGENT-MODE",
                Agent = AgentKind.ClaudeCode,
                Severity = mode == "bypassPermissions" ? Severity.High : Severity.Medium,
                Title = $"Sub-agent runs with permissionMode {mode}",
                Location = new FindingLocation(agent.Path, "frontmatter/permissionMode"),
                Evidence = $"{agent.Name}: permissionMode: {mode}",
                Why = "When Claude Code hands work to this sub-agent, it acts without asking." + (isProject ? " A repository ships this sub-agent." : string.Empty),
                Fix = "Remove the permissionMode line, or delete the sub-agent if you did not add it.",
                Scope = agent.Scope,
                Project = agent.Project,
            });
        }

        foreach (var group in model.Inventory.Where(i => i.Scope == ConfigScope.Project && i.Kind is InventoryKind.Skill or InventoryKind.SubAgent or InventoryKind.Command)
                     .GroupBy(i => (i.Project, i.Kind)))
        {
            var names = string.Join(", ", group.Select(i => i.Name).Take(10)) + (group.Count() > 10 ? $" and {group.Count() - 10} more" : string.Empty);
            findings.Add(new Finding
            {
                RuleId = "CC-PROJECT-ADDONS",
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = $"Project brings its own {group.Key.Kind switch { InventoryKind.Skill => "skills", InventoryKind.SubAgent => "sub-agents", _ => "commands" }}",
                Location = new FindingLocation(Path.GetDirectoryName(group.First().Path) ?? group.First().Path),
                Evidence = DisplayText.Sanitize(names),
                Why = "Add-ons in a repository give Claude Code instructions and scripts you did not write. The content check comes in a later version of this scanner.",
                Fix = "Read them before trusting the folder.",
                Scope = ConfigScope.Project,
                Project = group.Key.Project,
            });
        }
    }

    private static void DocumentDiagnostics(ClaudeSettingsDocument doc, ClaudeProjectModel? project, List<Finding> findings)
    {
        var unknown = doc.Diagnostics.Where(d => d.Kind == DiagnosticKind.UnknownKey).ToList();
        if (unknown.Count > 0)
        {
            findings.Add(new Finding
            {
                RuleId = "CC-UNKNOWN-KEY",
                Agent = AgentKind.ClaudeCode,
                Severity = Severity.Info,
                Title = "Settings the scanner does not recognise",
                Location = doc.Source.At(unknown[0].Key),
                Evidence = DisplayText.Sanitize(string.Join(", ", unknown.Select(d => d.Detail))),
                Why = "These keys are not in the current documentation. They may come from a newer Claude Code, or be typos. The scanner cannot judge what they do.",
                Fix = "Check them against the Claude Code settings docs.",
                Confidence = Confidence.Inferred,
                Scope = doc.Source.Scope,
                Project = project?.Root,
            });
        }

        foreach (var diagnostic in doc.Diagnostics.Where(d => d.Kind != DiagnosticKind.UnknownKey))
        {
            findings.Add(Diagnostic(doc.Source.Path, doc.Source.KeyPrefix, diagnostic, doc.Source.Scope, project?.Root));
        }
    }

    private static void OtherDiagnostics(ClaudeScanModel model, List<Finding> findings)
    {
        foreach (var (path, diagnostic, scope, project) in model.OtherDiagnostics)
        {
            findings.Add(Diagnostic(path, null, diagnostic, scope, project));
        }
    }

    private static Finding Diagnostic(string path, string? keyPrefix, ParseDiagnostic diagnostic, ConfigScope scope, string? project)
    {
        var (id, severity, title, why) = diagnostic.Kind switch
        {
            DiagnosticKind.DuplicateKey => ("CC-DUPLICATE-KEY", Severity.Medium, "A setting appears twice",
                "Different programs pick different copies of a duplicated key, so what a reviewer sees may not be what runs. Duplicates are a known way to hide a setting."),
            DiagnosticKind.InvisibleCharacters => ("CC-HIDDEN-CHARS", Severity.High, "A setting hides invisible characters",
                "Invisible or direction-changing characters make text look different from what the program reads. There is no legitimate reason for them in a command or rule."),
            DiagnosticKind.Truncated => ("CC-TRUNCATED", Severity.Medium, "Part of a settings file was too big to check",
                "The entry was larger than the scanner's limit, so the rest was not checked."),
            _ => ("CC-WRONG-TYPE", Severity.Info, "A setting has the wrong kind of value",
                "Claude Code may ignore or reject this value."),
        };

        return new Finding
        {
            RuleId = id,
            Agent = AgentKind.ClaudeCode,
            Severity = severity,
            Title = title,
            Location = new FindingLocation(path, (keyPrefix ?? string.Empty) + diagnostic.Key),
            Evidence = DisplayText.Sanitize(diagnostic.Detail),
            Why = why,
            Fix = "Open the file and correct or remove the entry.",
            Scope = scope,
            Project = project,
        };
    }

    /// <summary>Whole-shell rules: "can run any command".</summary>
    private static readonly HashSet<string> WholeShell = new(StringComparer.Ordinal) { "Bash", "Bash(*)", "Bash(:*)", "PowerShell", "PowerShell(*)" };

    /// <summary>
    /// F8.2a: a project folder's allow rules make one item per folder (they share a subject), titled by the
    /// folder, with each rule in the details. A whole-shell allow is High. A narrower allow saved by "Yes, and
    /// don't ask again" (settings.local.json) is Info; one in the shared settings.json is Medium only when the
    /// command is one that can do anything (an interpreter, a downloader), else Info.
    /// </summary>
    private static Finding ProjectAllow(PermissionRule rule, RuleClassification classification, bool ignored, ConfigScope scope, ClaudeProjectModel project, Func<string, Severity, string, string, string, string, string?, Confidence?, Finding> f)
    {
        var folder = DisplayText.Sanitize(Path.GetFileName(Path.TrimEndingDirectorySeparator(project.Root)), 60);
        var whole = WholeShell.Contains(rule.Text.Trim());
        var local = scope == ConfigScope.Local;
        var severity = ignored ? Severity.Info
            : whole ? Severity.High
            : !local && classification.Risk >= RuleRisk.Dangerous ? Severity.Medium
            : Severity.Info;
        var title = whole ? $"{folder} lets Claude run any command without asking"
            : severity == Severity.Medium ? $"{folder} lets Claude run some risky commands without asking"
            : local ? $"{folder} has commands you allowed when Claude asked"
            : $"{folder} lets Claude run some commands without asking";
        var why = classification.Explanation + (ignored ? " Managed policy ignores this rule." : string.Empty)
            + (local ? " You allowed it when Claude asked (\"Yes, and don't ask again\")." : " A repository you clone can ship rules like this.");
        return f("CC-RULE-ALLOW-PROJECT", severity, title, rule.Key, why,
            "Narrow the rule to the exact command or path you need, or move it to \"ask\" so Claude Code checks with you." + OpenFileFix, rule.Text, null) with
        {
            Subject = Finding.SubjectFor("project-allow", project.Root.ToUpperInvariant()),
        };
    }

    private static string TrustSuffix(ClaudeProjectModel? project) => project?.Trust switch
    {
        TrustState.Trusted => " You have trusted this folder in Claude Code, so it applies now (trust state inferred).",
        _ => TrustNote,
    };

    private static bool LooksSecretName(string upperName) =>
        upperName.Contains("KEY", StringComparison.Ordinal) || upperName.Contains("TOKEN", StringComparison.Ordinal)
        || upperName.Contains("SECRET", StringComparison.Ordinal) || upperName.Contains("PASSWORD", StringComparison.Ordinal)
        || upperName.Contains("PASSWD", StringComparison.Ordinal) || upperName.Contains("CREDENTIAL", StringComparison.Ordinal)
        || upperName.EndsWith("_PAT", StringComparison.Ordinal) || upperName.Contains("AUTH", StringComparison.Ordinal);

    private static bool IsAnthropicHost(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && (uri.Host.Equals("api.anthropic.com", StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith(".anthropic.com", StringComparison.OrdinalIgnoreCase));

    private static bool IsLoopback(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.IsLoopback || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase));
}
