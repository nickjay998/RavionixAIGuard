using System.Buffers.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.Secrets;

/// <summary>
/// F13 (owner-approved 2026-10-21): keys an AI agent can read outside settings files. Agents can open any file the
/// user can unless a deny rule stops them, so this looks where developer tools keep sign-ins:
/// <list type="bullet">
/// <item>Shell history (PSReadLine, bash, zsh): the secret detector, line by line, streamed with a size cap.</item>
/// <item>Credential files (git, npm, Yarn, netrc, PyPI, AWS, Docker, GitHub CLI, kubectl, Wrangler, Vercel, Azure,
/// gcloud): whether a live token is written in the file, or the tool keeps it in Windows' credential store or
/// encrypted with DPAPI.</item>
/// <item>SSH private keys with no passphrase: the first 200 bytes only (the header names the cipher), zeroed after.</item>
/// <item>AI chat logs: existence only. Conversations are never read (hard rule 1); the never-read list is unchanged.</item>
/// </list>
/// Each finding says what kind of secret and how many, never a value, and whether Claude Code's deny rules stop it
/// reading the file. Every path goes through <see cref="SafeFileReader"/>; nothing is written.
/// </summary>
public static partial class ReadableSecrets
{
    /// <summary>A history file larger than this is read only this far.</summary>
    public const long MaxHistoryBytes = 32L * 1024 * 1024;

    private const int MaxCredentialBytes = 1024 * 1024;
    private const int KeyHeaderBytes = 200;
    private const int MaxSshFiles = 100;

    public sealed record Result(IReadOnlyList<Finding> Findings, IReadOnlyList<string> Checked);

    /// <summary>What was found in one file: its kind for people, how many secrets, and whether they are protected.</summary>
    private sealed record Found(string RuleId, string Path, string What, int Count, string Noun, Protection Protection, string? Detail = null);

    private enum Protection
    {
        /// <summary>Written in the file as plain text.</summary>
        Plain,

        /// <summary>Kept in Windows' credential store, a keyring or DPAPI; the file names it but holds no usable token.</summary>
        Store,
    }

    public static Result Scan(AgentScanContext context, IReadOnlyList<PermissionRule> claudeRules, IReadOnlyList<string> otherAgents, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(claudeRules);
        ArgumentNullException.ThrowIfNull(otherAgents);
        var found = new List<Found>();
        var checkedFiles = new List<string>();

        History(context, found, checkedFiles, cancellationToken);
        CredentialFiles(context, found, checkedFiles, cancellationToken);
        SshKeys(context, found, checkedFiles, cancellationToken);

        var findings = found.Select(f => ToFinding(f, context.Environment, claudeRules, otherAgents)).ToList();
        findings.AddRange(Transcripts(context, claudeRules, otherAgents));
        return new Result(findings, checkedFiles);
    }

    // ---- Shell history -------------------------------------------------------------------------------------------

    private static void History(AgentScanContext context, List<Found> found, List<string> checkedFiles, CancellationToken cancellationToken)
    {
        var env = context.Environment;

        // PSReadLine saves one file per host: $Host.Name + "_history.txt" (ConsoleHost, Visual Studio Code Host).
        var psReadLine = Path.Combine(env.AppData, "Microsoft", "Windows", "PowerShell", "PSReadLine");
        var lister = new SafeDirectoryLister(context.Reader);
        foreach (var file in lister.Walk(psReadLine, maxDepth: 0).Entries.Where(e => !e.IsDirectory && e.Name.EndsWith("_history.txt", StringComparison.OrdinalIgnoreCase)).Take(20))
        {
            HistoryFile(context, file.FullPath, "SEC-HISTORY-POWERSHELL", $"PowerShell history ({file.Name[..^"_history.txt".Length]})", found, checkedFiles, cancellationToken);
        }

        HistoryFile(context, Path.Combine(env.UserProfile, ".bash_history"), "SEC-HISTORY-BASH", "Bash history", found, checkedFiles, cancellationToken);
        HistoryFile(context, Path.Combine(env.UserProfile, ".zsh_history"), "SEC-HISTORY-ZSH", "Zsh history", found, checkedFiles, cancellationToken);
    }

    private static void HistoryFile(AgentScanContext context, string path, string ruleId, string what, List<Found> found, List<string> checkedFiles, CancellationToken cancellationToken)
    {
        using var stream = context.Reader.OpenStream(path, long.MaxValue, out var opened);
        if (stream is null)
        {
            return;
        }

        checkedFiles.Add(opened.Path);
        var kinds = new SortedSet<string>(StringComparer.Ordinal);
        var count = 0;
        using (var lines = new StreamReader(new BoundedStream(stream, MaxHistoryBytes), Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
        {
            var block = new StringBuilder();
            string? line;
            while ((line = lines.ReadLine()) is not null)
            {
                block.Append(line).Append('\n');
                if (block.Length >= 256 * 1024)
                {
                    count += Sweep(context.Secrets, block, kinds);
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }

            count += Sweep(context.Secrets, block, kinds);
        }

        if (count > 0)
        {
            found.Add(new Found(ruleId, opened.Path, what, count, count == 1 ? "key" : "keys", Protection.Plain, string.Join(", ", kinds)));
        }
    }

    /// <summary>Runs the detector over a block and forgets the text: only the count and the providers are kept.</summary>
    private static int Sweep(SecretDetector detector, StringBuilder block, SortedSet<string> kinds)
    {
        if (block.Length == 0)
        {
            return 0;
        }

        var hits = detector.Scan(block.ToString());
        block.Clear();
        foreach (var hit in hits)
        {
            kinds.Add(hit.Provider);
        }

        return hits.Count;
    }

    // ---- Credential files ----------------------------------------------------------------------------------------

    private static void CredentialFiles(AgentScanContext context, List<Found> found, List<string> checkedFiles, CancellationToken cancellationToken)
    {
        var env = context.Environment;
        var home = env.UserProfile;

        void Lines(string ruleId, string what, string path, Regex token, string noun)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Text(context, path, checkedFiles) is not { } text)
            {
                return;
            }

            var count = text.Split('\n').Count(l => token.IsMatch(l));
            if (count > 0)
            {
                found.Add(new Found(ruleId, path, what, count, count == 1 ? noun : noun + "s", Protection.Plain));
            }
        }

        // https://git-scm.com/docs/git-credential-store: one URL per line, https://user:password@host.
        Lines("SEC-CREDFILE-GIT", "Git's saved passwords (~/.git-credentials)", Path.Combine(home, ".git-credentials"), GitCredential(), "saved password");
        Lines("SEC-CREDFILE-GIT", "Git's saved passwords (~/.config/git/credentials)", Path.Combine(home, ".config", "git", "credentials"), GitCredential(), "saved password");

        // https://docs.npmjs.com/cli/configuring-npm/npmrc: _authToken, _auth, _password. A ${VAR} reference is not a token.
        Lines("SEC-CREDFILE-NPM", "npm's sign-in token (~/.npmrc)", Path.Combine(home, ".npmrc"), NpmToken(), "token");

        // https://yarnpkg.com/configuration/yarnrc: npmAuthToken, npmAuthIdent.
        Lines("SEC-CREDFILE-YARN", "Yarn's sign-in token (~/.yarnrc.yml)", Path.Combine(home, ".yarnrc.yml"), YarnToken(), "token");

        // https://everything.curl.dev/usingcurl/netrc: _netrc on Windows, .netrc too.
        foreach (var name in new[] { "_netrc", ".netrc" })
        {
            Lines("SEC-CREDFILE-NETRC", $"Saved logins for curl and git (~/{name})", Path.Combine(home, name), NetrcPassword(), "password");
        }

        // https://packaging.python.org/en/latest/specifications/pypirc/: password (often a pypi- token).
        Lines("SEC-CREDFILE-PYPI", "PyPI upload password (~/.pypirc)", Path.Combine(home, ".pypirc"), PypiPassword(), "password");

        // https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html
        Lines("SEC-CREDFILE-AWS", "AWS keys (~/.aws/credentials)", Path.Combine(home, ".aws", "credentials"), AwsSecret(), "secret key");

        // https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/
        Lines("SEC-CREDFILE-KUBE", "Kubernetes sign-ins (~/.kube/config)", Path.Combine(home, ".kube", "config"), KubeSecret(), "credential");

        Docker(context, Path.Combine(home, ".docker", "config.json"), found, checkedFiles);
        GitHubCli(context, found, checkedFiles);
        Wrangler(context, found, checkedFiles, Lines);
        Vercel(context, found, checkedFiles);
        Azure(context, found);
        Gcloud(context, found);
    }

    /// <summary>
    /// https://docs.docker.com/reference/cli/docker/login/#credential-stores: "auths" with an "auth" value is the login
    /// itself, base64; "credsStore" or "credHelpers" keep it in Windows' credential store instead.
    /// </summary>
    private static void Docker(AgentScanContext context, string path, List<Found> found, List<string> checkedFiles)
    {
        if (Json(context, path, checkedFiles) is not { } doc)
        {
            return;
        }

        using (doc)
        {
            var root = doc.RootElement;
            var plain = root.TryGetProperty("auths", out var auths) && auths.ValueKind == JsonValueKind.Object
                ? auths.EnumerateObject().Count(a => a.Value.ValueKind == JsonValueKind.Object
                    && ((a.Value.TryGetProperty("auth", out var auth) && auth.ValueKind == JsonValueKind.String && auth.GetString()!.Length > 0)
                        || (a.Value.TryGetProperty("identitytoken", out var id) && id.ValueKind == JsonValueKind.String && id.GetString()!.Length > 0)))
                : 0;
            var store = root.TryGetProperty("credsStore", out var cs) && cs.ValueKind == JsonValueKind.String && cs.GetString()!.Length > 0
                || (root.TryGetProperty("credHelpers", out var ch) && ch.ValueKind == JsonValueKind.Object && ch.EnumerateObject().Any());
            if (plain > 0)
            {
                found.Add(new Found("SEC-CREDFILE-DOCKER", path, "Docker registry logins (~/.docker/config.json)", plain, plain == 1 ? "login" : "logins", Protection.Plain));
            }
            else if (store)
            {
                found.Add(new Found("SEC-CREDFILE-DOCKER", path, "Docker registry logins (~/.docker/config.json)", 0, "login", Protection.Store, "kept in Windows' credential store"));
            }
        }
    }

    /// <summary>
    /// GitHub CLI: hosts.yml in %APPDATA%\GitHub CLI (or GH_CONFIG_DIR, ~/.config/gh). It holds oauth_token only when
    /// the system credential store was not used (https://cli.github.com/manual/gh_auth_login, --insecure-storage).
    /// </summary>
    private static void GitHubCli(AgentScanContext context, List<Found> found, List<string> checkedFiles)
    {
        foreach (var path in new[] { Path.Combine(context.Environment.AppData, "GitHub CLI", "hosts.yml"), Path.Combine(context.Environment.UserProfile, ".config", "gh", "hosts.yml") })
        {
            if (Text(context, path, checkedFiles) is not { } text)
            {
                continue;
            }

            var tokens = text.Split('\n').Count(l => GhToken().IsMatch(l));
            found.Add(tokens > 0
                ? new Found("SEC-CREDFILE-GH", path, "GitHub CLI sign-in (hosts.yml)", tokens, tokens == 1 ? "token" : "tokens", Protection.Plain)
                : new Found("SEC-CREDFILE-GH", path, "GitHub CLI sign-in (hosts.yml)", 0, "token", Protection.Store, "kept in Windows' credential store"));
        }
    }

    private static void Wrangler(AgentScanContext context, List<Found> found, List<string> checkedFiles, Action<string, string, string, Regex, string> lines)
    {
        _ = checkedFiles;
        foreach (var path in WranglerConfigs(context.Environment))
        {
            lines("SEC-CREDFILE-WRANGLER", "Cloudflare Wrangler sign-in", path, WranglerToken(), "token");

            // --use-keyring keeps it encrypted in default.enc, with the key in Windows' credential store.
            var encrypted = Path.ChangeExtension(path, ".enc");
            if (context.Reader.Probe(encrypted).Status == ReadStatus.Ok)
            {
                found.Add(new Found("SEC-CREDFILE-WRANGLER", encrypted, "Cloudflare Wrangler sign-in", 0, "token", Protection.Store, "encrypted, with its key in Windows' credential store"));
            }
        }
    }

    /// <summary>
    /// Wrangler's login file: the legacy ~/.wrangler when it exists, else the xdg-app-paths config folder
    /// (https://github.com/cloudflare/workers-sdk/blob/main/packages/workers-utils/src/global-wrangler-config-path.ts).
    /// </summary>
    internal static IEnumerable<string> WranglerConfigs(ScanEnvironment env) =>
    [
        Path.Combine(env.AppData, "xdg.config", ".wrangler", "config", "default.toml"),
        Path.Combine(env.UserProfile, ".wrangler", "config", "default.toml"),
    ];

    /// <summary>
    /// Vercel CLI's auth.json: a "token" value is the sign-in. Its folder is an xdg-app-paths data folder on Windows,
    /// or the legacy ~/.now (https://github.com/vercel/vercel/blob/main/packages/cli-config/src/paths.ts).
    /// </summary>
    private static void Vercel(AgentScanContext context, List<Found> found, List<string> checkedFiles)
    {
        foreach (var path in VercelAuthFiles(context.Environment))
        {
            if (Json(context, path, checkedFiles) is not { } doc)
            {
                continue;
            }

            using (doc)
            {
                if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("token", out var token) && token.ValueKind == JsonValueKind.String && token.GetString()!.Length > 0)
                {
                    found.Add(new Found("SEC-CREDFILE-VERCEL", path, "Vercel CLI sign-in (auth.json)", 1, "token", Protection.Plain));
                }
            }
        }
    }

    internal static IEnumerable<string> VercelAuthFiles(ScanEnvironment env) =>
    [
        Path.Combine(env.AppData, "xdg.data", "com.vercel.cli", "auth.json"),
        Path.Combine(env.AppData, "xdg.data", "now", "auth.json"),
        Path.Combine(env.UserProfile, ".now", "auth.json"),
    ];

    /// <summary>
    /// Azure CLI (~/.azure). Its token cache is msal_token_cache.bin, encrypted with DPAPI on Windows; a .json cache or
    /// the old accessTokens.json is plain text. Existence only: the file name says which.
    /// https://learn.microsoft.com/en-us/cli/azure/msal-based-azure-cli
    /// </summary>
    private static void Azure(AgentScanContext context, List<Found> found)
    {
        var azure = Path.Combine(context.Environment.UserProfile, ".azure");
        foreach (var (name, protection) in new[]
        {
            ("accessTokens.json", Protection.Plain), ("msal_token_cache.json", Protection.Plain), ("service_principal_entries.json", Protection.Plain),
            ("msal_token_cache.bin", Protection.Store), ("service_principal_entries.bin", Protection.Store),
        })
        {
            var path = Path.Combine(azure, name);
            if (context.Reader.Probe(path).Status == ReadStatus.Ok)
            {
                found.Add(new Found("SEC-CREDFILE-AZURE", path, $"Azure CLI sign-in ({name})", protection == Protection.Plain ? 1 : 0, "token cache", protection,
                    protection == Protection.Store ? "encrypted with DPAPI for your Windows account" : null));
            }
        }
    }

    /// <summary>
    /// Google Cloud SDK (%APPDATA%\gcloud on Windows): credentials.db, access_tokens.db and the application default
    /// credentials hold tokens as plain data. Existence only. https://cloud.google.com/sdk/docs/configurations
    /// </summary>
    private static readonly string[] GcloudFiles = ["credentials.db", "access_tokens.db", "application_default_credentials.json"];

    private static void Gcloud(AgentScanContext context, List<Found> found)
    {
        var gcloud = Path.Combine(context.Environment.AppData, "gcloud");
        var present = GcloudFiles
            .Select(n => Path.Combine(gcloud, n))
            .Where(p => context.Reader.Probe(p).Status == ReadStatus.Ok)
            .ToList();
        if (present.Count > 0)
        {
            found.Add(new Found("SEC-CREDFILE-GCLOUD", present[0], "Google Cloud SDK sign-in (%APPDATA%\\gcloud)", present.Count, present.Count == 1 ? "credential file" : "credential files", Protection.Plain));
        }
    }

    // ---- SSH keys --------------------------------------------------------------------------------------------------

    private static void SshKeys(AgentScanContext context, List<Found> found, List<string> checkedFiles, CancellationToken cancellationToken)
    {
        var ssh = Path.Combine(context.Environment.UserProfile, ".ssh");
        var lister = new SafeDirectoryLister(context.Reader);
        foreach (var file in lister.Walk(ssh, maxDepth: 0).Entries.Where(e => !e.IsDirectory && MaybeKey(e.Name)).Take(MaxSshFiles))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var read = context.Reader.ReadPrefix(file.FullPath, KeyHeaderBytes);
            if (read.Status != ReadStatus.Ok)
            {
                continue;
            }

            checkedFiles.Add(read.Path);
            var noPassphrase = SshKeyHeader.HasNoPassphrase(read.Content.Span);

            // The prefix may hold the start of the key; it is cleared before it is let go.
            if (MemoryMarshal.TryGetArray(read.Content, out var segment) && segment.Array is not null)
            {
                CryptographicOperations.ZeroMemory(segment.AsSpan());
            }

            if (noPassphrase == true)
            {
                found.Add(new Found("SEC-SSH-NOPASS", read.Path, $"SSH private key {file.Name} with no passphrase", 1, "key", Protection.Plain));
            }
        }
    }

    private static bool MaybeKey(string name) =>
        !name.EndsWith(".pub", StringComparison.OrdinalIgnoreCase)
        && !name.StartsWith("known_hosts", StringComparison.OrdinalIgnoreCase)
        && !name.StartsWith("authorized_keys", StringComparison.OrdinalIgnoreCase)
        && !name.Equals("config", StringComparison.OrdinalIgnoreCase)
        && !name.Equals("environment", StringComparison.OrdinalIgnoreCase);

    // ---- AI chat logs: existence only -------------------------------------------------------------------------------

    /// <summary>
    /// Hard rule 1: conversations are never read. These folders are on the never-read list; only whether they exist is
    /// checked, so the finding can say that keys pasted into a chat are kept there, readable by other agents.
    /// </summary>
    private static IEnumerable<Finding> Transcripts(AgentScanContext context, IReadOnlyList<PermissionRule> claudeRules, IReadOnlyList<string> otherAgents)
    {
        var env = context.Environment;
        foreach (var (ruleId, agent, folder, where) in new[]
        {
            ("SEC-TRANSCRIPT-CLAUDE", "Claude Code", Path.Combine(env.ClaudeConfigDir, "projects"), "~/.claude/projects"),
            ("SEC-TRANSCRIPT-CODEX", "Codex", Path.Combine(env.CodexHome, "sessions"), "~/.codex/sessions"),
            ("SEC-TRANSCRIPT-GEMINI", "Gemini CLI", Path.Combine(env.UserProfile, ".gemini", "tmp"), "~/.gemini/tmp"),
        })
        {
            var (full, _, failure) = context.Reader.Resolve(folder, ignoreNeverRead: true, expectDirectory: true);
            if (failure is not null)
            {
                continue;
            }

            var others = otherAgents.Where(a => a != agent).ToList();
            yield return new Finding
            {
                RuleId = ruleId,
                Agent = AgentKind.Workstation,
                Severity = Severity.Info,
                Title = $"{agent} keeps your chats in {where}",
                Location = new FindingLocation(full, "chat history (not opened)"),
                Why = $"A key you paste into a chat with {agent} is saved there. AI Guard never reads your chats, so it can't tell whether one holds a key. "
                    + (others.Count > 0 ? $"{Join(others)} can read these files." : "Other AI agents and programs you run can read these files."),
                Fix = "Don't paste keys into a chat. If you did, change the key." + (agent == "Claude Code" ? " Claude Code deletes chats older than its cleanupPeriodDays setting (30 days unless you change it)." : string.Empty),
                Scope = ConfigScope.User,
                Confidence = Confidence.Certain,
            };
        }

        _ = claudeRules;
    }

    // ---- Shared ----------------------------------------------------------------------------------------------------

    private static Finding ToFinding(Found f, ScanEnvironment env, IReadOnlyList<PermissionRule> claudeRules, IReadOnlyList<string> otherAgents)
    {
        var blocking = ClaudeReadRules.Blocking(claudeRules, f.Path, env);
        var others = otherAgents.Where(a => a != "Claude Code").ToList();
        var readers = blocking is not null
            ? $"Claude Code is blocked from reading it ({blocking.Text}). " + (others.Count > 0 ? $"{Join(others)} can read it." : "Other AI agents you run can read it.")
            : (otherAgents.Count > 0 ? $"{Join(otherAgents)} can read it." : "Any AI agent you run can read it.") + " No deny rule stops Claude Code from opening it.";
        var rule = DenyRuleFor(f.RuleId, f.Path, env);

        var severity = f.Protection == Protection.Store ? Severity.Info : blocking is null ? Severity.High : Severity.Medium;
        var history = f.RuleId.StartsWith("SEC-HISTORY-", StringComparison.Ordinal);
        var key = f.Protection == Protection.Store
            ? f.Detail ?? "kept outside the file"
            : $"{f.Count} {f.Noun}" + (f.Detail is { Length: > 0 } d ? $" ({d})" : string.Empty);

        return new Finding
        {
            RuleId = f.RuleId,
            Agent = AgentKind.Workstation,
            Severity = severity,
            Title = f.Protection == Protection.Store
                ? $"{f.What}: no token in the file"
                : blocking is null ? $"{f.What} can be read by AI agents" : $"{f.What} can be read by agents other than Claude Code",
            Location = new FindingLocation(f.Path, key),
            Why = f.Protection == Protection.Store
                ? $"The file only names where the sign-in is kept ({f.Detail}), so an agent reading it gets no token."
                : (history
                    ? $"{f.Count} {f.Noun} typed into a command {(f.Count == 1 ? "was" : "were")} saved in your {f.What}. "
                    : f.RuleId == "SEC-SSH-NOPASS"
                        ? "Anyone who copies this key can sign in where it's trusted: it has no passphrase to stop them. "
                        : $"The file holds {f.Count} {f.Noun} in plain text. ")
                    + readers,
            Fix = f.Protection == Protection.Store
                ? "Nothing to change."
                : history
                    ? "Remove those lines from the history file, then change each key: it has been where agents can read it. Set keys in your session from a password manager rather than typing them into commands."
                    : f.RuleId == "SEC-SSH-NOPASS"
                        ? $"Add a passphrase (ssh-keygen -p -f \"{f.Path}\"; AI Guard never runs it). Block Claude Code from reading the folder with the deny rule {rule}, which AI Guard can add for you."
                        : $"Block Claude Code from reading it with the deny rule {rule}, which AI Guard can add for you. Other agents have no such rule, so sign out of tools you no longer use, and change the token if it may have been read.",
            Guard = f.Protection == Protection.Store || history ? null : new GuardHint(GuardKind.DenyRule, rule, "your Claude Code settings (~/.claude/settings.json)"),
            Scope = ConfigScope.User,
            Subject = Finding.SubjectFor("readable", f.RuleId + "|" + f.Path.ToUpperInvariant()),
        };
    }

    /// <summary>
    /// F13.1 (Advisor): ~/.npmrc and ~/.pypirc are one item each. The per-key leak found in the file (the secret
    /// sweep) and the "who can read it" finding become one finding titled from the leak, with both actions: change the
    /// key, and the deny rule. Its evidence keeps each key's masked form and fingerprint. The per-key findings stay in
    /// <c>SecretFindings</c>; the ones folded in are returned so the report lists the file once.
    /// </summary>
    public static (IReadOnlyList<Finding> Readable, IReadOnlyList<Finding> Folded) Fold(IReadOnlyList<Finding> readable, IReadOnlyList<Finding> secrets)
    {
        ArgumentNullException.ThrowIfNull(readable);
        ArgumentNullException.ThrowIfNull(secrets);
        var folded = new List<Finding>();
        var result = new List<Finding>();
        foreach (var f in readable)
        {
            var where = f.RuleId switch { "SEC-CREDFILE-NPM" => "~/.npmrc", "SEC-CREDFILE-PYPI" => "~/.pypirc", _ => null };
            var keys = where is null || f.Severity <= Severity.Info ? [] : secrets
                .Where(s => s.RelatedLocations.Count == 0 && s.Severity > Severity.Info && string.Equals(s.Location.Path, f.Location.Path, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (keys.Count == 0)
            {
                result.Add(f);
                continue;
            }

            folded.AddRange(keys);
            result.Add(f with
            {
                Severity = (Severity)Math.Max((int)f.Severity, keys.Max(k => (int)k.Severity)),
                Title = $"A key is saved in {where}",
                Evidence = string.Join("; ", keys.Select(k => k.Evidence)),
                Fix = "Change the key at its provider: it has been where any program can read it. Keep the new one out of the file, in an environment variable the file refers to (${NAME}). "
                    + f.Fix,
            });
        }

        return (result, folded);
    }

    /// <summary>The rules whose finding gets the one-click Claude Code deny rule (history is advice only).</summary>
    public static IReadOnlySet<string> DenyFixRules { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "SEC-CREDFILE-GIT", "SEC-CREDFILE-NPM", "SEC-CREDFILE-YARN", "SEC-CREDFILE-NETRC", "SEC-CREDFILE-PYPI", "SEC-CREDFILE-AWS",
        "SEC-CREDFILE-DOCKER", "SEC-CREDFILE-GH", "SEC-CREDFILE-KUBE", "SEC-CREDFILE-WRANGLER", "SEC-CREDFILE-VERCEL", "SEC-CREDFILE-AZURE",
        "SEC-CREDFILE-GCLOUD", "SEC-SSH-NOPASS",
    };

    /// <summary>The deny rule for a finding's file: the whole ~/.ssh folder for a key, the gcloud folder, else the file.</summary>
    public static string DenyRuleFor(string ruleId, string path, ScanEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(ruleId);
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(environment);
        var folder = ruleId is "SEC-SSH-NOPASS" or "SEC-CREDFILE-GCLOUD" or "SEC-CREDFILE-AZURE";
        var rule = ClaudeReadRules.DenyRuleFor(folder ? Path.GetDirectoryName(path)! : path, environment);
        return folder ? rule[..^1] + "/**)" : rule;
    }

    private static string Join(IReadOnlyList<string> names) => names.Count switch
    {
        1 => names[0],
        2 => $"{names[0]} and {names[1]}",
        _ => string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1],
    };

    private static string? Text(AgentScanContext context, string path, List<string> checkedFiles)
    {
        var read = context.Reader.ReadAll(path, MaxCredentialBytes);
        if (!read.IsOk)
        {
            return null;
        }

        checkedFiles.Add(read.Path);
        return Encoding.UTF8.GetString(read.Content.Span);
    }

    private static JsonDocument? Json(AgentScanContext context, string path, List<string> checkedFiles)
    {
        var read = context.Reader.ReadAll(path, MaxCredentialBytes);
        if (!read.IsOk)
        {
            return null;
        }

        checkedFiles.Add(read.Path);
        try
        {
            return JsonDocument.Parse(read.Content, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 64 });
        }
        catch (JsonException)
        {
            return null;
        }
    }

    [GeneratedRegex(@"^\s*[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^@\s]+@", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GitCredential();

    [GeneratedRegex(@"(?:^|:)\s*_(?:authToken|auth|password)\s*=\s*(?!\$\{)\S", RegexOptions.CultureInvariant)]
    private static partial Regex NpmToken();

    [GeneratedRegex(@"^\s*npmAuth(?:Token|Ident)\s*:\s*[""']?(?!\$\{)[^\s""']", RegexOptions.CultureInvariant)]
    private static partial Regex YarnToken();

    [GeneratedRegex(@"(?:^|\s)password\s+\S", RegexOptions.CultureInvariant)]
    private static partial Regex NetrcPassword();

    [GeneratedRegex(@"^\s*password\s*[=:]\s*\S", RegexOptions.CultureInvariant)]
    private static partial Regex PypiPassword();

    [GeneratedRegex(@"^\s*(?:aws_secret_access_key|aws_session_token)\s*=\s*\S", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AwsSecret();

    [GeneratedRegex(@"^\s*(?:token|client-key-data|password)\s*:\s*[""']?[^\s""']", RegexOptions.CultureInvariant)]
    private static partial Regex KubeSecret();

    [GeneratedRegex(@"^\s*oauth_token\s*:\s*[""']?[^\s""']", RegexOptions.CultureInvariant)]
    private static partial Regex GhToken();

    [GeneratedRegex(@"^\s*(?:oauth_token|refresh_token|api_token)\s*=\s*""?[^\s""]", RegexOptions.CultureInvariant)]
    private static partial Regex WranglerToken();

    /// <summary>Stops reading after a fixed number of bytes, so a huge history file is read only so far.</summary>
    private sealed class BoundedStream(Stream inner, long max) : Stream
    {
        private long _left = max;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_left <= 0)
            {
                return 0;
            }

            var read = inner.Read(buffer, offset, (int)Math.Min(count, _left));
            _left -= read;
            return read;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

/// <summary>
/// F13: whether an SSH private key has a passphrase, from its first bytes only. PEM keys say "Proc-Type: 4,ENCRYPTED"
/// (or BEGIN ENCRYPTED PRIVATE KEY); OpenSSH keys name their cipher and KDF ("none" means no passphrase) right after
/// the "openssh-key-v1" magic (https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key); PuTTY keys say
/// "Encryption: none". Null when it can't tell.
/// </summary>
public static class SshKeyHeader
{
    private static readonly byte[] Magic = "openssh-key-v1\0"u8.ToArray();

    public static bool? HasNoPassphrase(ReadOnlySpan<byte> start)
    {
        var text = Encoding.ASCII.GetString(start);
        if (text.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
        {
            return false;
        }

        if (text.Contains("-----BEGIN PRIVATE KEY-----", StringComparison.Ordinal))
        {
            return true;
        }

        if (System.Text.RegularExpressions.Regex.IsMatch(text, "-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)))
        {
            return !text.Contains("ENCRYPTED", StringComparison.Ordinal);
        }

        if (text.StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal))
        {
            var encryption = text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("Encryption:", StringComparison.Ordinal));
            return encryption is null ? null : encryption.EndsWith(" none", StringComparison.Ordinal);
        }

        const string OpenSsh = "-----BEGIN OPENSSH PRIVATE KEY-----";
        var at = text.IndexOf(OpenSsh, StringComparison.Ordinal);
        if (at < 0)
        {
            return null;
        }

        var body = new string([.. text[(at + OpenSsh.Length)..].Where(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/')]);
        body = body[..(body.Length / 4 * 4)];
        var bytes = new byte[Base64.GetMaxDecodedFromUtf8Length(body.Length)];
        if (Base64.DecodeFromUtf8(Encoding.ASCII.GetBytes(body), bytes, out _, out var written) is not (System.Buffers.OperationStatus.Done or System.Buffers.OperationStatus.InvalidData) || written < Magic.Length + 8)
        {
            return null;
        }

        try
        {
            var data = bytes.AsSpan(0, written);
            if (!data.StartsWith(Magic))
            {
                return null;
            }

            var rest = data[Magic.Length..];
            if (!Next(ref rest, out var cipher) || !Next(ref rest, out var kdf))
            {
                return null;
            }

            return cipher == "none" && kdf == "none";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }

        static bool Next(ref Span<byte> span, out string value)
        {
            value = string.Empty;
            if (span.Length < 4)
            {
                return false;
            }

            var length = (span[0] << 24) | (span[1] << 16) | (span[2] << 8) | span[3];
            if (length < 0 || length > 64 || span.Length < 4 + length)
            {
                return false;
            }

            value = Encoding.ASCII.GetString(span.Slice(4, length));
            span = span[(4 + length)..];
            return true;
        }
    }
}
