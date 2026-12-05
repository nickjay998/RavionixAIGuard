using System.Text.Json;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>What to scan.</summary>
public sealed record ClaudeScanRequest
{
    /// <summary>Project folders the user chose to scan.</summary>
    public IReadOnlyList<string> ProjectRoots { get; init; } = [];

    /// <summary>Also scan project folders Claude Code has recorded in ~/.claude.json.</summary>
    public bool IncludeKnownProjects { get; init; }

    /// <summary>F19: each project's findings (masked), as soon as that project is read.</summary>
    public Action<IReadOnlyList<Finding>>? ProjectFound { get; init; }
}

/// <summary>The Claude Code part of a scan: what was read, what it means, and the effective posture per project.</summary>
public sealed record ClaudeScanResult(
    ClaudeScanModel Model,
    IReadOnlyList<Finding> Findings,
    IReadOnlyList<ClaudePosture> Postures);

/// <summary>
/// Reads every Claude Code configuration source, read-only, and judges it.
/// <para>
/// Sources and precedence are in docs/design-note.md section 2.1 and 3. Nothing here starts a
/// process, opens a socket or writes a file; every read goes through <see cref="SafeFileReader"/>.
/// </para>
/// </summary>
public sealed class ClaudeCodeScanner
{
    public const string PolicySubKey = @"SOFTWARE\Policies\ClaudeCode";
    public const string PolicyValueName = "Settings";

    /// <summary>Instruction files read at a project root (https://code.claude.com/docs/en/memory).</summary>
    private static readonly string[] ProjectInstructionFiles = ["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"];

    private readonly ScanEnvironment _environment;
    private readonly SafeFileReader _reader;
    private readonly IPolicyRegistry _registry;
    private readonly SafeDirectoryLister _lister;
    private readonly SecretDetector _secrets;

    public ClaudeCodeScanner(ScanEnvironment environment, SafeFileReader reader, IPolicyRegistry registry)
        : this(environment, reader, registry, new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()))
    {
    }

    public ClaudeCodeScanner(ScanEnvironment environment, SafeFileReader reader, IPolicyRegistry registry, SecretDetector secrets)
    {
        _secrets = secrets ?? throw new ArgumentNullException(nameof(secrets));
        _environment = environment ?? throw new ArgumentNullException(nameof(environment));
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _lister = new SafeDirectoryLister(reader);
    }

    private ReadLimits Limits => _reader.Limits;

    public ClaudeScanResult Scan(ClaudeScanRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var model = new ClaudeScanModel
        {
            Environment = _environment,
            Installation = ClaudeInstallationProbe.Probe(_environment, _reader),
        };

        LoadManaged(model);
        cancellationToken.ThrowIfCancellationRequested();

        var claudeDir = _environment.ClaudeConfigDir;
        model.User = LoadSettings(model, Path.Combine(claudeDir, "settings.json"), ConfigScope.User, "user settings", project: null);

        LoadGlobalConfigs(model, cancellationToken);
        LoadUserAddOns(model);
        CheckCredentials(model);

        foreach (var root in ProjectRoots(model, request))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var project = LoadProject(model, root);
            model.Projects.Add(project);

            // F19: this project's findings as soon as it is read, for the scan screen's counters (the same ones the
            // full evaluation below gives).
            request.ProjectFound?.Invoke([.. ClaudeRules.ProjectFindings(model, project).Select(_secrets.Redact)]);
        }

        // Last pass: anything key-shaped that reached a finding by any route is masked.
        var findings = ClaudeRules.Evaluate(model).Select(_secrets.Redact).ToList();
        var postures = model.Projects.Count > 0
            ? model.Projects.Select(p => ClaudePosture.For(model, p)).ToList()
            : [ClaudePosture.For(model, project: null)];

        return new ClaudeScanResult(model, findings, postures);
    }

    private void LoadManaged(ClaudeScanModel model)
    {
        var hklm = LoadRegistry(model, PolicyHive.LocalMachine);
        model.MachinePolicy = hklm;
        if (hklm is not null)
        {
            model.Managed.Add(hklm);
        }

        var managedDir = Path.Combine(_environment.ProgramFiles, "ClaudeCode");
        var managedFile = LoadSettings(model, Path.Combine(managedDir, "managed-settings.json"), ConfigScope.Managed, "managed settings", project: null);
        if (managedFile is not null)
        {
            model.Managed.Add(managedFile);
        }

        // Drop-ins merge after managed-settings.json, alphabetically. Hidden and non-.json files are ignored.
        var dropIns = _lister.Walk(Path.Combine(managedDir, "managed-settings.d"), maxDepth: 0);
        foreach (var entry in dropIns.Entries
                     .Where(e => !e.IsDirectory && !e.Name.StartsWith('.') && e.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                     .OrderBy(e => e.Name, StringComparer.Ordinal))
        {
            var doc = LoadSettings(model, entry.FullPath, ConfigScope.Managed, "managed settings drop-in", project: null);
            if (doc is not null)
            {
                model.Managed.Add(doc);
            }
        }

        model.UserPolicy = LoadRegistry(model, PolicyHive.CurrentUser);

        var managedMcp = Path.Combine(managedDir, "managed-mcp.json");
        LoadMcpFile(model, managedMcp, McpOrigin.Managed, ConfigScope.Managed, "managed tool servers", project: null, model.ManagedServers);

        // Not read by current Claude Code; loaded only so the report can say so.
        model.LegacyManaged = LoadSettings(model, Path.Combine(_environment.ProgramData, "ClaudeCode", "managed-settings.json"), ConfigScope.Machine, "legacy managed settings (not enforced)", project: null);

        var managedClaude = Path.Combine(managedDir, ".claude");
        var collector = new ClaudeInventoryCollector(_reader);
        collector.CollectAddOns(managedClaude, ConfigScope.Managed, project: null);
        collector.CollectInstructionFile(Path.Combine(managedDir, "CLAUDE.md"), ConfigScope.Managed, project: null);
        model.Inventory.AddRange(collector.Items);
        ReportSkipped(model, collector, ConfigScope.Managed, null);
    }

    private ClaudeSettingsDocument? LoadRegistry(ClaudeScanModel model, PolicyHive hive)
    {
        var value = _registry.ReadString(hive, PolicySubKey, PolicyValueName, Limits.MaxConfigBytes);
        var display = $"{value.DisplayPath}";
        var scope = hive == PolicyHive.LocalMachine ? ConfigScope.Managed : ConfigScope.User;

        switch (value.Status)
        {
            case PolicyValueStatus.NotFound:
                return null;
            case PolicyValueStatus.WrongType:
                model.Problems.Add(new SourceProblem(display, scope, ReadStatus.Failed, null, "The Settings value is not a string, so Claude Code cannot read it.", null));
                return null;
            case PolicyValueStatus.TooLarge:
                model.Problems.Add(new SourceProblem(display, scope, ReadStatus.TooLarge, null, "The Settings value is larger than the 1 MiB limit.", null));
                return null;
            case PolicyValueStatus.AccessDenied:
                model.Problems.Add(new SourceProblem(display, scope, ReadStatus.AccessDenied, null, "The policy key could not be read.", null));
                return null;
        }

        // Both hives are managed-tier when applied; the label says which, and HKCU applies only alone.
        var source = new SettingsSource(ConfigScope.Managed, display, KeyPrefix: PolicyValueName)
        {
            Label = hive == PolicyHive.LocalMachine ? "managed policy (HKLM registry)" : "user policy (HKCU registry, user-writable)",
        };

        return ParseSettings(model, System.Text.Encoding.UTF8.GetBytes(value.Value ?? string.Empty), source);
    }

    private ClaudeSettingsDocument? LoadSettings(ClaudeScanModel model, string path, ConfigScope scope, string label, string? project)
    {
        var read = _reader.ReadAll(path, Limits.MaxConfigBytes);
        if (read.Status == ReadStatus.NotFound)
        {
            return null;
        }

        if (!read.IsOk)
        {
            model.Problems.Add(new SourceProblem(read.Path, scope, read.Status, null, read.Detail ?? "The file could not be read.", project));
            return null;
        }

        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(read.Content.Span));
        return ParseSettings(model, read.Content, new SettingsSource(scope, read.Path, Project: project) { Label = label, ContentSha256 = hash });
    }

    private ClaudeSettingsDocument? ParseSettings(ClaudeScanModel model, ReadOnlyMemory<byte> content, SettingsSource source)
    {
        using var parsed = JsonInput.ParseObject(content, Limits.MaxJsonDepth);
        if (!parsed.IsUsable)
        {
            model.Problems.Add(new SourceProblem(source.Path, source.Scope, null, parsed.Status, parsed.Error ?? "The file is not valid settings JSON.", source.Project));
            return null;
        }

        if (parsed.Status == JsonParseStatus.Lenient)
        {
            // Claude Code reports this file as a Settings Error. We still read it, fail-safe, and say so.
            model.Problems.Add(new SourceProblem(source.Path, source.Scope, null, JsonParseStatus.Lenient, "The file uses comments or trailing commas, which Claude Code rejects as a Settings Error.", source.Project));
            source = source with { Lenient = true };
        }

        Sweep(model, parsed.Document!.RootElement, source.Path, source.KeyPrefix, string.Empty, source.Scope, source.Project);
        return ClaudeSettingsParser.Parse(parsed.Document!.RootElement, source, Limits.MaxListItems);
    }

    private void LoadMcpFile(ClaudeScanModel model, string path, McpOrigin origin, ConfigScope scope, string label, string? project, List<McpServer> target)
    {
        var read = _reader.ReadAll(path, Limits.MaxConfigBytes);
        if (read.Status == ReadStatus.NotFound)
        {
            return;
        }

        if (!read.IsOk)
        {
            model.Problems.Add(new SourceProblem(read.Path, scope, read.Status, null, read.Detail ?? "The file could not be read.", project));
            return;
        }

        using var parsed = JsonInput.ParseObject(read.Content, Limits.MaxJsonDepth);
        if (!parsed.IsUsable)
        {
            model.Problems.Add(new SourceProblem(read.Path, scope, null, parsed.Status, parsed.Error ?? "Not valid JSON.", project));
            return;
        }

        var source = new SettingsSource(scope, read.Path, Project: project) { Label = label, Lenient = parsed.Status == JsonParseStatus.Lenient };
        if (source.Lenient)
        {
            model.Problems.Add(new SourceProblem(read.Path, scope, null, JsonParseStatus.Lenient, "The file uses comments or trailing commas, which strict JSON readers reject.", project));
        }

        var root = parsed.Document!.RootElement;
        var diagnostics = new List<ParseDiagnostic>();
        Sweep(model, root, read.Path, null, string.Empty, scope, project);

        // .mcp.json and managed-mcp.json wrap servers in "mcpServers"; some plugin files are the bare map.
        if (root.TryGetProperty("mcpServers", out var servers))
        {
            target.AddRange(McpServerParser.Parse(servers, origin, source, JsonPointer.Of("mcpServers"), Limits.MaxListItems, diagnostics));
        }
        else if (origin == McpOrigin.Plugin)
        {
            target.AddRange(McpServerParser.Parse(root, origin, source, string.Empty, Limits.MaxListItems, diagnostics));
        }

        model.OtherDiagnostics.AddRange(diagnostics.Select(d => (read.Path, d, scope, project)));
    }

    private void LoadGlobalConfigs(ClaudeScanModel model, CancellationToken cancellationToken)
    {
        var candidates = new List<string> { Path.Combine(_environment.UserProfile, ".claude.json") };
        if (!string.IsNullOrWhiteSpace(_environment.ClaudeConfigDirOverride))
        {
            candidates.Add(Path.Combine(_environment.ClaudeConfigDir, ".claude.json"));
        }

        foreach (var path in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var config = ClaudeGlobalConfigReader.Read(path, _reader, cancellationToken);
            if (!config.Exists)
            {
                continue;
            }

            model.GlobalConfigs.Add(config);

            if (config.ReadStatus != ReadStatus.Ok)
            {
                model.Problems.Add(new SourceProblem(path, ConfigScope.User, config.ReadStatus, null, config.Error ?? "The file could not be read.", null));
                continue;
            }

            if (config.ExtractStatus is not ExtractStatus.Ok)
            {
                model.Problems.Add(new SourceProblem(path, ConfigScope.User, ReadStatus.Failed, JsonParseStatus.Malformed, config.Error ?? "Part of the file could not be read.", null));
            }

            foreach (var oversized in config.OversizedPointers)
            {
                model.OtherDiagnostics.Add((path, new ParseDiagnostic(DiagnosticKind.Truncated, oversized, "This entry is larger than the read limit and was not checked."), ConfigScope.User, null));
            }

            foreach (var value in config.SecretValues)
            {
                using var parsedValue = JsonInput.ParseObjectOrValue(value.Utf8, Limits.MaxJsonDepth);
                if (parsedValue is not null)
                {
                    Sweep(model, parsedValue.RootElement, path, null, JsonPointer.Of([.. value.Path]), ConfigScope.User, null);
                }
            }

            // The raw values were needed only for the sweep; nothing raw stays in the model (promise 2).
            config.SecretValues.Clear();

            model.UserServers.AddRange(config.UserServers);
            model.OtherDiagnostics.AddRange(config.Diagnostics.Select(d => (path, d, ConfigScope.User, (string?)null)));
        }
    }

    private void LoadUserAddOns(ClaudeScanModel model)
    {
        var claudeDir = _environment.ClaudeConfigDir;
        var collector = new ClaudeInventoryCollector(_reader);
        collector.CollectAddOns(claudeDir, ConfigScope.User, project: null);
        collector.CollectInstructionFile(Path.Combine(claudeDir, "CLAUDE.md"), ConfigScope.User, project: null);
        model.Inventory.AddRange(collector.Items);
        ReportSkipped(model, collector, ConfigScope.User, null);

        LoadPlugins(model, Path.Combine(claudeDir, "plugins"));
    }

    /// <summary>
    /// Installed plugins, from plugins/installed_plugins.json ("records each install with its scope,
    /// installPath, and version": https://code.claude.com/docs/en/plugins/loading). The exact shape is
    /// not documented, so every object with an installPath is taken. Each install path is checked like
    /// any other path, and only the plugin's manifest, hooks/hooks.json and .mcp.json are read.
    /// </summary>
    private void LoadPlugins(ClaudeScanModel model, string pluginsDir)
    {
        var record = _reader.ReadAll(Path.Combine(pluginsDir, "installed_plugins.json"), Limits.MaxConfigBytes);
        if (record.Status == ReadStatus.NotFound)
        {
            return;
        }

        if (!record.IsOk)
        {
            model.Problems.Add(new SourceProblem(record.Path, ConfigScope.User, record.Status, null, record.Detail ?? "The file could not be read.", null));
            return;
        }

        using var parsed = JsonInput.ParseObject(record.Content, Limits.MaxJsonDepth);
        if (!parsed.IsUsable)
        {
            model.Problems.Add(new SourceProblem(record.Path, ConfigScope.User, null, parsed.Status, parsed.Error ?? "Not valid JSON.", null));
            return;
        }

        var installs = new List<(string Name, string InstallPath, string? Version, string Key)>();
        FindInstalls(parsed.Document!.RootElement, string.Empty, null, installs, depth: 0);

        var seenInstalls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, installPath, version, keyPath) in installs.Take(Limits.MaxListItems))
        {
            // The same install can be recorded once per scope; read it once.
            if (!seenInstalls.Add(name + "|" + installPath))
            {
                continue;
            }

            var display = DisplayText.Sanitize(name, 256);
            var probe = _reader.Resolve(installPath, ignoreNeverRead: false, expectDirectory: true);
            var attributes = new Dictionary<string, string>(StringComparer.Ordinal) { ["record"] = record.Path + " @ " + keyPath };
            if (version is not null)
            {
                attributes["version"] = DisplayText.Sanitize(version, 64);
            }

            if (probe.Failure is not null || !Path.IsPathFullyQualified(installPath))
            {
                attributes["status"] = probe.Failure?.Detail ?? "The install path is not a local folder.";
                model.Inventory.Add(new InventoryItem(InventoryKind.Plugin, display, DisplayText.Sanitize(installPath, 512), ConfigScope.Plugin, 0, null, attributes));
                continue;
            }

            var folder = probe.FullPath;
            model.Inventory.Add(new InventoryItem(InventoryKind.Plugin, display, folder, ConfigScope.Plugin, 0, null, attributes));

            var hooksFile = _reader.ReadAll(Path.Combine(folder, "hooks", "hooks.json"), Limits.MaxConfigBytes);
            if (hooksFile.IsOk)
            {
                using var hooksJson = JsonInput.ParseObject(hooksFile.Content, Limits.MaxJsonDepth);
                if (hooksJson.IsUsable)
                {
                    Sweep(model, hooksJson.Document!.RootElement, hooksFile.Path, null, string.Empty, ConfigScope.Plugin, null);
                    var source = new SettingsSource(ConfigScope.Plugin, hooksFile.Path) { Label = $"plugin {display}", PluginId = name };
                    var doc = ClaudeSettingsParser.Parse(hooksJson.Document!.RootElement, source, Limits.MaxListItems);
                    model.PluginHooks.AddRange(doc.Hooks);
                }
                else
                {
                    model.Problems.Add(new SourceProblem(hooksFile.Path, ConfigScope.Plugin, null, hooksJson.Status, hooksJson.Error ?? "Not valid JSON.", null));
                }
            }

            var before = model.PluginServers.Count;
            LoadMcpFile(model, Path.Combine(folder, ".mcp.json"), McpOrigin.Plugin, ConfigScope.Plugin, $"plugin {display}", project: null, model.PluginServers);
            for (var i = before; i < model.PluginServers.Count; i++)
            {
                model.PluginServers[i] = model.PluginServers[i] with { Source = model.PluginServers[i].Source with { PluginId = name } };
            }

            var collector = new ClaudeInventoryCollector(_reader);
            collector.CollectSkills(Path.Combine(folder, "skills"), ConfigScope.Plugin, project: null);
            model.Inventory.AddRange(collector.Items);
            ReportSkipped(model, collector, ConfigScope.Plugin, null);
        }
    }

    private static void FindInstalls(JsonElement element, string keyPath, string? name, List<(string, string, string?, string)> installs, int depth)
    {
        if (depth > 6 || installs.Count > 10_000)
        {
            return;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            if (element.TryGetProperty("installPath", out var install) && install.ValueKind == JsonValueKind.String)
            {
                var version = element.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
                installs.Add((name ?? "plugin", install.GetString() ?? string.Empty, version, keyPath));
                return;
            }

            foreach (var property in element.EnumerateObject())
            {
                FindInstalls(property.Value, JsonPointer.Append(keyPath, property.Name), property.Name, installs, depth + 1);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var item in element.EnumerateArray())
            {
                FindInstalls(item, JsonPointer.Append(keyPath, index++), name, installs, depth + 1);
            }
        }
    }

    /// <summary>
    /// The credentials file is never opened (Advisor ruling). Its existence is checked, and its
    /// permissions are read from the security descriptor, which does not read file content.
    /// </summary>
    private void CheckCredentials(ClaudeScanModel model)
    {
        var path = Path.Combine(_environment.ClaudeConfigDir, ".credentials.json");
        model.CredentialsPath = path;
        var probe = _reader.Probe(path, ignoreNeverRead: true);

        if (probe.Status == ReadStatus.NotFound)
        {
            model.Credentials = CredentialsState.Absent;
            return;
        }

        if (!OperatingSystem.IsWindows() || probe.Status != ReadStatus.Ok)
        {
            model.Credentials = probe.Status == ReadStatus.Ok ? CredentialsState.Present : CredentialsState.PermissionsUnknown;
            return;
        }

        model.Credentials = CredentialFiles.Check(path);
    }

    private IEnumerable<string> ProjectRoots(ClaudeScanModel model, ClaudeScanRequest request)
    {
        var roots = new List<string>();
        roots.AddRange(request.ProjectRoots);

        if (request.IncludeKnownProjects)
        {
            roots.AddRange(model.GlobalConfigs.SelectMany(c => c.Projects.Keys));
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in roots)
        {
            // Paths from ~/.claude.json are data, not instructions: each is validated like any other.
            if (string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root))
            {
                continue;
            }

            var resolved = _reader.Resolve(root, ignoreNeverRead: false, expectDirectory: true);
            if (resolved.Failure is not null)
            {
                if (resolved.Failure.Status != ReadStatus.NotFound)
                {
                    model.Problems.Add(new SourceProblem(resolved.FullPath, ConfigScope.Project, resolved.Failure.Status, null, resolved.Failure.Detail ?? "The folder could not be scanned.", resolved.FullPath));
                }

                continue;
            }

            if (seen.Add(resolved.FullPath))
            {
                yield return resolved.FullPath;
            }
        }
    }

    private ClaudeProjectModel LoadProject(ClaudeScanModel model, string root)
    {
        var project = new ClaudeProjectModel(root);
        var dotClaude = Path.Combine(root, ".claude");

        // Working in the home folder: its .claude is the user folder, already read as user settings
        // and user add-ons. Only settings.local.json acts as project-local there.
        project.IsUserHome = SamePath(dotClaude, _environment.ClaudeConfigDir);

        project.Shared = project.IsUserHome
            ? null
            : LoadSettings(model, Path.Combine(dotClaude, "settings.json"), ConfigScope.Project, "project settings (shared, usually committed)", root);
        project.Local = LoadSettings(model, Path.Combine(dotClaude, "settings.local.json"), ConfigScope.Local, "project local settings", root);
        LoadMcpFile(model, Path.Combine(root, ".mcp.json"), McpOrigin.ProjectFile, ConfigScope.Project, "project tool servers (.mcp.json)", root, project.McpFileServers);

        foreach (var config in model.GlobalConfigs)
        {
            var match = config.Projects.FirstOrDefault(p => SamePath(p.Key, root));
            if (match.Value is null)
            {
                continue;
            }

            project.GlobalState = match.Value;
            project.LocalServers.AddRange(match.Value.LocalServers.Select(s => s with { Source = s.Source with { Project = root } }));
            project.Trust = match.Value.TrustAccepted switch
            {
                true => TrustState.Trusted,
                false => TrustState.NotTrusted,
                null => project.Trust,
            };
        }

        var collector = new ClaudeInventoryCollector(_reader);
        if (!project.IsUserHome)
        {
            collector.CollectAddOns(dotClaude, ConfigScope.Project, root);
        }

        foreach (var instruction in ProjectInstructionFiles.Concat(project.IsUserHome ? [] : [Path.Combine(".claude", "CLAUDE.md")]))
        {
            collector.CollectInstructionFile(Path.Combine(root, instruction), ConfigScope.Project, root);
        }

        model.Inventory.AddRange(collector.Items);
        ReportSkipped(model, collector, ConfigScope.Project, root);
        return project;
    }

    private void Sweep(ClaudeScanModel model, System.Text.Json.JsonElement root, string path, string? keyPrefix, string basePointer, ConfigScope scope, string? project) =>
        model.Secrets.AddRange(SecretSweep.Json(_secrets, root, path, keyPrefix, basePointer, AgentKind.ClaudeCode, scope, project));

    /// <summary>~/.claude.json may write a project path with forward slashes or different case.</summary>
    internal static bool SamePath(string recorded, string root)
    {
        try
        {
            var a = Path.TrimEndingDirectorySeparator(Path.GetFullPath(recorded.Replace('/', Path.DirectorySeparatorChar)));
            var b = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>
    /// Entries the inventory walk did not enter: links (never followed), folders or files it may not
    /// read, entry limits. Each becomes a source problem so it is reported, never silently skipped
    /// (M7a). Never-read refusals are by design and are not reported.
    /// </summary>
    private static void ReportSkipped(ClaudeScanModel model, ClaudeInventoryCollector collector, ConfigScope scope, string? project)
    {
        foreach (var skipped in collector.Skipped.Where(s => s.Reason is not (ReadStatus.Refused or ReadStatus.NotFound)).DistinctBy(s => s.FullPath, StringComparer.OrdinalIgnoreCase))
        {
            model.Problems.Add(new SourceProblem(skipped.FullPath, scope, skipped.Reason, null, skipped.Detail ?? "This entry could not be read.", project));
        }
    }

}
