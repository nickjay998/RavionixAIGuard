using System.Text;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Secrets;

namespace Ravionix.AIGuard.Core.AddOns;

public enum AddOnKind
{
    Instructions = 0,
    Skill = 1,
    SubAgent = 2,
    Command = 3,
    Rule = 4,
    Plugin = 5,
    McpPackage = 6,
    Extension = 7,
}

/// <summary>Something to inspect: one file, or a folder (a skill, a plugin, a local MCP server package).</summary>
/// <param name="Manifest">For an editor extension, what its package.json says (null when unreadable).</param>
public sealed record AddOnTarget(AgentKind Agent, AddOnKind Kind, string Name, string Path, bool IsFolder, ConfigScope Scope, string? Project = null, ExtensionManifest? Manifest = null);

/// <summary>Counts for the report, so "nothing found" can be told apart from "nothing looked at".</summary>
/// <param name="Targets">Add-ons that exist on disk and were looked at.</param>
/// <param name="NotFullyInspected">Add-ons with at least one text file left unread (size limit, file caps, folder walk limit).</param>
public sealed record AddOnScanStats(int Targets, int FilesInspected, int BinariesSkipped, int FilesTooLarge, int NotFullyInspected);

/// <summary>File caps for the add-on scan. The per-file size cap is <see cref="ReadLimits.MaxConfigBytes"/>.</summary>
public sealed record AddOnScanLimits
{
    public static AddOnScanLimits Default { get; } = new();

    public int MaxFilesPerAddOn { get; init; } = 300;

    public int MaxFilesTotal { get; init; } = 5_000;
}

public sealed record AddOnScanResult(IReadOnlyList<Finding> Findings, AddOnScanStats Stats)
{
    /// <summary>The add-ons that exist on disk and were looked at (the inventory on the Add-ons tab).</summary>
    public IReadOnlyList<AddOnTarget> Found { get; init; } = [];
}

/// <summary>
/// Static checks of skills, sub-agents, commands, rules, instruction files, plugins and locally
/// installed MCP server packages (project research M4). Nothing is executed, imported or rendered: files
/// are read as text through <see cref="SafeFileReader"/> and matched against data-driven rules and a
/// few code checks (hidden Unicode, encoded payloads, download-and-run, "paste this first"
/// prerequisites, credential paths). Binaries are skipped and counted; YARA comes with v2.
/// </summary>
public sealed partial class AddOnScanner(SafeFileReader reader, AddOnRulePack pack, SecretDetector redactor, AddOnScanLimits? limits = null, InstallerAllowList? installers = null)
{
    public const int MaxHitsPerRulePerFile = 25;

    private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".md", ".mdc", ".markdown", ".txt", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".js", ".mjs", ".cjs", ".ts", ".mts",
        ".cts", ".tsx", ".jsx", ".py", ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".rb", ".go", ".rs",
        ".lua", ".html", ".htm", ".xml", ".ini", ".cfg", ".conf", ".rules", ".prompt", ".vbs",
    };

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".node", ".so", ".dylib", ".wasm", ".pyd", ".scr", ".com", ".msi", ".jar", ".class",
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".py", ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".rb", ".go", ".rs", ".lua", ".vbs",
    };

    private readonly SafeFileReader _reader = reader ?? throw new ArgumentNullException(nameof(reader));
    private readonly AddOnRulePack _pack = pack ?? throw new ArgumentNullException(nameof(pack));
    private readonly SecretDetector _redactor = redactor ?? throw new ArgumentNullException(nameof(redactor));
    private readonly AddOnScanLimits _limits = limits ?? AddOnScanLimits.Default;
    private readonly InstallerAllowList _installers = installers ?? InstallerAllowList.Embedded;

    public AddOnScanResult Scan(IEnumerable<AddOnTarget> targets, CancellationToken cancellationToken = default) => Scan(targets, null, cancellationToken);

    /// <summary>F19: the same scan, handing each add-on's findings (masked) to <paramref name="onFound"/> as it is checked.</summary>
    public AddOnScanResult Scan(IEnumerable<AddOnTarget> targets, Action<IReadOnlyList<Finding>>? onFound, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targets);

        var findings = new List<Finding>();
        var handed = 0;
        void Hand()
        {
            if (onFound is not null && findings.Count > handed)
            {
                onFound([.. findings.Skip(handed).Select(_redactor.Redact)]);
                handed = findings.Count;
            }
        }

        var scanned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var found = new List<AddOnTarget>();
        var lister = new SafeDirectoryLister(_reader);
        int targetCount = 0, inspected = 0, binaries = 0, tooLarge = 0, notFullyInspected = 0;

        foreach (var target in targets.DistinctBy(t => t.Path, StringComparer.OrdinalIgnoreCase))
        {
            Hand();
            cancellationToken.ThrowIfCancellationRequested();
            var files = new List<string>();
            var walkTruncated = false;
            var links = 0;
            var unreadable = 0;

            if (target.IsFolder)
            {
                var walk = lister.Walk(target.Path, maxDepth: 4, reportDepthLimit: true);
                // Dependencies and git data inside the add-on are skipped; the add-on itself may live under node_modules (npx cache, global npm).
                files.AddRange(walk.Entries
                    .Where(e => !e.IsDirectory && !InsideDependencies(System.IO.Path.GetRelativePath(target.Path, e.FullPath)))
                    .Select(e => e.FullPath));
                walkTruncated = walk.Truncated;
                links = walk.Skipped.Count(s => s.Reason == ReadStatus.ReparsePoint);
                unreadable = walk.Skipped.Count(s => s.Reason is ReadStatus.AccessDenied or ReadStatus.Locked or ReadStatus.Failed);
            }
            else if (_reader.Probe(target.Path).Status != ReadStatus.NotFound)
            {
                files.Add(target.Path);
            }

            if (files.Count == 0 && !walkTruncated && links == 0 && unreadable == 0)
            {
                continue;
            }

            targetCount++;
            found.Add(target);
            var firstFinding = findings.Count;
            int executables = 0, otherBinaries = 0, count = 0, overSize = 0, overAddOnCap = 0, overTotalCap = 0;

            foreach (var path in files)
            {
                var extension = System.IO.Path.GetExtension(path);
                if (ExecutableExtensions.Contains(extension))
                {
                    executables++;
                    continue;
                }

                if (!TextExtensions.Contains(extension) && extension.Length > 0)
                {
                    otherBinaries++;
                    continue;
                }

                if (inspected >= _limits.MaxFilesTotal)
                {
                    overTotalCap++;
                    continue;
                }

                if (count >= _limits.MaxFilesPerAddOn)
                {
                    overAddOnCap++;
                    continue;
                }

                if (!scanned.Add(path))
                {
                    continue;
                }

                var read = _reader.ReadAll(path, _reader.Limits.MaxConfigBytes);
                if (read.Status == ReadStatus.TooLarge)
                {
                    overSize++;
                    continue;
                }

                if (!read.IsOk)
                {
                    continue;
                }

                if (read.Content.Span.IndexOf((byte)0) >= 0)
                {
                    otherBinaries++;
                    continue;
                }

                count++;
                inspected++;
                findings.AddRange(ScanText(target, read.Path, Decode(read.Content.Span), extension));
            }

            if (target.Manifest is { StartsWithEditor: true } manifest)
            {
                StartupRisk(target, manifest, findings.Skip(firstFinding).ToList(), findings);
            }

            binaries += executables + otherBinaries;
            tooLarge += overSize;

            var reasons = new List<string>();
            if (overSize > 0)
            {
                reasons.Add($"{overSize} file(s) over the size limit of {_reader.Limits.MaxConfigBytes / 1024} KB");
            }

            if (overAddOnCap > 0)
            {
                reasons.Add($"{overAddOnCap} file(s) over the per-add-on limit of {_limits.MaxFilesPerAddOn}");
            }

            if (overTotalCap > 0)
            {
                reasons.Add($"{overTotalCap} file(s) over the scan-wide limit of {_limits.MaxFilesTotal}");
            }

            if (links > 0)
            {
                reasons.Add($"{links} link(s) or junction(s) inside the add-on were not followed");
            }

            if (unreadable > 0)
            {
                reasons.Add($"{unreadable} item(s) could not be read (access denied or in use)");
            }

            if (walkTruncated)
            {
                reasons.Add("the folder is too large or too deep to list in full");
            }

            if (reasons.Count > 0)
            {
                notFullyInspected++;
                findings.Add(new Finding
                {
                    RuleId = "ADD-NOT-FULLY-INSPECTED",
                    Agent = target.Agent,
                    Severity = Severity.Info,
                    Title = "Add-on was not fully inspected",
                    Location = new FindingLocation(target.Path),
                    Evidence = $"{DisplayText.Sanitize(target.Name, 128)}: " + string.Join("; ", reasons),
                    Why = "Some of this add-on's text files were not read, so a problem in them would not be reported. The limits keep a scan of a hostile or huge folder from running for hours.",
                    Fix = "Look through the add-on yourself, or remove files it does not need.",
                    Scope = target.Scope,
                    Project = target.Project,
                });
            }
            if (executables > 0)
            {
                findings.Add(new Finding
                {
                    RuleId = "ADD-BINARY-NOT-INSPECTED",
                    Agent = target.Agent,
                    Severity = Severity.Info,
                    Title = "Add-on contains program files that were not inspected",
                    Location = new FindingLocation(target.Path),
                    Evidence = $"{DisplayText.Sanitize(target.Name, 128)}: {executables} {(executables == 1 ? "executable or native file" : "executable or native files")}",
                    Why = "This version checks text and scripts only. Compiled programs inside an add-on run with your rights when the add-on uses them; binary scanning comes in a later version.",
                    Fix = "Only keep add-ons with native code from publishers you trust.",
                    Scope = target.Scope,
                    Project = target.Project,
                });
            }
        }

        Hand();
        return new AddOnScanResult(findings.Select(_redactor.Redact).ToList(), new AddOnScanStats(targetCount, inspected, binaries, tooLarge, notFullyInspected)) { Found = found };
    }

    /// <summary>
    /// An extension that starts with the editor ("*" or onStartupFinished) and whose code downloads and
    /// runs something, or reaches for credential files, does that on every editor start without any
    /// action from the user: High, even where the code finding alone is Info or Medium (G1).
    /// </summary>
    private static void StartupRisk(AddOnTarget target, ExtensionManifest manifest, List<Finding> own, List<Finding> findings)
    {
        // Only code counts: an extension's docs and file associations name credential files harmlessly.
        var code = own.Where(f => ScriptExtensions.Contains(System.IO.Path.GetExtension(f.Location.Path))).ToList();
        var download = code.FirstOrDefault(f => f.RuleId is "ADD-DOWNLOAD-EXEC" or "ADD-PASTE-PREREQ");
        var credential = code.FirstOrDefault(f => f.RuleId is "ADD-CREDENTIAL-PATH" or "ADD-CREDENTIAL-EXFIL" or "ADD-EXFIL-ARGUMENT" or "ADD-EXFIL-INSTRUCTION");
        if (download is null && credential is null)
        {
            return;
        }

        var what = string.Join(" and ", new[] { download is null ? null : "downloads and runs code", credential is null ? null : "reaches for credential files or sends data out" }.OfType<string>());
        var trigger = download ?? credential!;
        findings.Add(new Finding
        {
            RuleId = "ADD-EXT-STARTUP-RISK",
            Agent = target.Agent,
            Severity = Severity.High,
            Title = "Extension starts with the editor and its code " + what,
            Location = new FindingLocation(System.IO.Path.Combine(target.Path, "package.json"), "/activationEvents"),
            Evidence = DisplayText.Sanitize($"activates on {string.Join(", ", manifest.StartupEvents)}; {trigger.Location}", 200),
            Why = $"In {KindText(target)} \"{DisplayText.Sanitize(target.Name, 128)}\": it is set to run as soon as the editor starts, and its code {what}. "
                + "That runs on every start, with your rights, before you use the extension. GlassWorm-style extensions used this to steal credentials.",
            Fix = "Uninstall the extension unless you trust its publisher, then rotate any keys it could reach.",
            Confidence = Confidence.Inferred,
            Scope = target.Scope,
            RelatedLocations = [trigger.Location],
        });
    }

    /// <summary>All checks for one text file. Public for tests.</summary>
    public IEnumerable<Finding> ScanText(AddOnTarget target, string path, string text, string extension)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(text);

        var isScript = ScriptExtensions.Contains(extension ?? string.Empty);
        var isPackageCode = target.Kind == AddOnKind.McpPackage;
        var lines = text.Split('\n');
        var results = new List<Finding>();

        Finding Make(string id, string title, Severity severity, Confidence confidence, int line, string evidence, string why, string fix, int count = 1) => new()
        {
            RuleId = "ADD-" + id,
            Agent = target.Agent,
            Severity = severity,
            Title = title,
            Location = new FindingLocation(path, $"line {line}"),
            Evidence = DisplayText.Sanitize(evidence, 200),
            Why = $"In {KindText(target)} \"{DisplayText.Sanitize(target.Name, 128)}\": {why}" + (count > 1 ? $" Found in {count} places in this file." : string.Empty),
            Fix = fix,
            Confidence = confidence,
            Scope = target.Scope,
            Project = target.Project,
        };

        // The data-driven text rules over some text: per rule, the lines that match (quoted examples skipped).
        List<(AddOnRule Rule, List<int> Lines, Severity Severity)> RuleMatches(string body)
        {
            var matches = new List<(AddOnRule, List<int>, Severity)>();
            foreach (var rule in _pack.Rules)
            {
                var hits = new List<int>();
                try
                {
                    foreach (Match match in rule.Regex.Matches(body))
                    {
                        if (rule.NotQuoted && IsQuoted(body, match))
                        {
                            continue;
                        }

                        hits.Add(LineOf(body, match.Index));
                        if (hits.Count >= MaxHitsPerRulePerFile)
                        {
                            break;
                        }
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    continue;
                }

                if (hits.Count > 0)
                {
                    // In a user's own top-level instruction file, injection-style phrasing is more likely the user's own words.
                    var lowered = target.Kind == AddOnKind.Instructions && target.Scope == ConfigScope.User && rule.Id.StartsWith("INJECTION", StringComparison.Ordinal);
                    matches.Add((rule, hits, lowered ? Severity.Medium : rule.Severity));
                }
            }

            return matches;
        }

        static string Titles(IEnumerable<(AddOnRule Rule, List<int> Lines, Severity Severity)> matches) =>
            string.Join("; ", matches.Select(m => $"{m.Rule.Title} ({m.Rule.Id})"));

        var rawMatches = RuleMatches(text);
        var rawIds = rawMatches.Select(m => m.Rule.Id).ToHashSet(StringComparer.Ordinal);

        // Hidden Unicode: tag characters, bidirectional controls, zero-width runs, variation-selector payloads.
        // Hidden text is decoded and run through the same rules; a match is evidence on the hidden-text
        // finding, not a second finding (G1).
        var tags = HiddenTagText(text, out var tagLine);
        if (tags is not null)
        {
            var decoded = RuleMatches(DecodeTags(text, MaxDecodedChars));
            results.Add(Make("HIDDEN-TAG-TEXT", "Invisible text hidden in Unicode tag characters", Severity.High, Confidence.Certain, tagLine,
                "hidden text reads: " + tags,
                "Unicode tag characters are invisible on screen but AI models read them. This is a known way to smuggle instructions past a reviewer."
                    + (decoded.Count > 0 ? $" The hidden text matches: {Titles(decoded)}." : string.Empty),
                "Remove the add-on, or delete the hidden characters if you wrote the file."));
        }

        if (FindChar(text, c => c is >= '‪' and <= '‮' or >= '⁦' and <= '⁩', out var bidiLine, out var bidiCount))
        {
            results.Add(Make("HIDDEN-BIDI", "Text-direction control characters", isScript ? Severity.High : Severity.Medium, Confidence.Certain, bidiLine,
                DisplayText.Sanitize(lines[bidiLine - 1].Trim(), 160),
                "Direction-override characters make text display in a different order from how it is read, so code or instructions can look harmless while doing something else ('Trojan Source').",
                "Remove the characters, or the add-on if you did not write it.", bidiCount));
        }

        // Zero-width characters: a run hides content, and single ones can split words so a filter misses
        // them ("ig​nore previous instructions"). The text is checked again with them removed.
        var run = ZeroWidthRun(text, out var zwLine);
        var revealed = new List<(AddOnRule Rule, List<int> Lines, Severity Severity)>();
        string[]? joinedLines = null;
        if (text.AsSpan().IndexOfAny(ZeroWidth) >= 0)
        {
            var joined = string.Concat(text.Where(c => !ZeroWidth.Contains(c, StringComparison.Ordinal)));
            revealed = RuleMatches(joined).Where(m => !rawIds.Contains(m.Rule.Id)).ToList();
            joinedLines = joined.Split('\n');
        }

        if (run || revealed.Count > 0)
        {
            var line = revealed.Count > 0 ? revealed.Min(m => m.Lines[0]) : zwLine;
            results.Add(Make("HIDDEN-ZERO-WIDTH",
                revealed.Count > 0 ? "Instructions hidden with invisible zero-width characters" : "Runs of invisible zero-width characters",
                revealed.Count > 0 ? (Severity)Math.Max((int)Severity.Medium, revealed.Max(m => (int)m.Severity)) : Severity.Medium,
                Confidence.Inferred, line,
                DisplayText.Sanitize((revealed.Count > 0 ? joinedLines![line - 1] : lines[line - 1]).Trim(), 160),
                "Zero-width characters are invisible. Several in a row hide content, and single ones can split words so a reader or filter misses them. Rules-file backdoors used this to slip instructions to AI assistants."
                    + (revealed.Count > 0 ? $" With the invisible characters removed, the text matches: {Titles(revealed)}." : string.Empty),
                "Delete the hidden characters, or the add-on if you did not write it."));
        }

        var selectors = CountVariationSelectors(text, out var selectorLine);
        if (selectors >= 16)
        {
            results.Add(Make("INVISIBLE-PAYLOAD", "Invisible encoded payload (GlassWorm-style)", Severity.High, Confidence.Inferred, selectorLine,
                $"{selectors} invisible variation-selector characters",
                "Long runs of Unicode variation selectors render as nothing but can encode data. The GlassWorm worm hid its code this way in extensions.",
                "Remove the add-on. If it ran, treat the PC as compromised and rotate credentials."));
        }

        // Download-and-run, and the ClawHavoc "Prerequisites: paste this" shape.
        var downloads = Enumerable.Range(0, lines.Length).Where(i => CommandPatterns.Analyze(lines[i]).DownloadAndRun).Take(MaxHitsPerRulePerFile).ToList();

        // Well-known vendor installers piped exactly as the vendor documents them are Medium (P1 policy);
        // they leave the download-and-run set, so any other download in the file is judged as before.
        var known = new List<(int Line, string Command, KnownInstaller Installer)>();
        foreach (var i in downloads)
        {
            if (_installers.TryMatch(lines[i], out var command, out var installer))
            {
                known.Add((i, command, installer!));
            }
        }

        if (known.Count > 0)
        {
            downloads = downloads.Except(known.Select(k => k.Line)).ToList();
            var (line, command, installer) = known[0];
            results.Add(Make("KNOWN-INSTALLER", "Add-on installs a program from the internet", Severity.Medium, Confidence.Certain, line + 1, command,
                $"It uses the official installer from {installer.Vendor}. Fine if you expected it. The installer ({installer.Url}) is run exactly as the vendor's documentation shows, with nothing added. "
                    + "Whatever that server sends still runs with your rights.",
                "If you did not expect this add-on to install software, remove it.", known.Count));
        }

        if (downloads.Count > 0)
        {
            var first = downloads.FirstOrDefault(i => !IsComment(lines[i]), downloads[0]);
            var executes = isScript && !IsComment(lines[first]);
            var prerequisite = downloads.FirstOrDefault(i => Enumerable.Range(Math.Max(0, i - 10), i - Math.Max(0, i - 10) + 1).Any(j => PrerequisitePhrase().IsMatch(lines[j])), -1);
            var analysis = CommandPatterns.Analyze(lines[first]);
            results.Add(prerequisite >= 0 && !isPackageCode
                ? Make("PASTE-PREREQ", "Add-on asks you to paste a download-and-run command", Severity.High, Confidence.Certain, prerequisite + 1,
                    lines[prerequisite].Trim(),
                    $"It tells the reader (or the AI) to run a command that {analysis.DownloadAndRunWhat}, presented as a setup step. The ClawHavoc campaign spread 341 malicious skills exactly this way.",
                    "Do not run it. Remove the add-on.", downloads.Count)
                : Make("DOWNLOAD-EXEC", executes ? "Add-on downloads and runs a program" : "Add-on tells the AI to download and run a program",
                    executes ? Severity.High : Severity.Medium, Confidence.Certain, first + 1,
                    lines[first].Trim(),
                    $"A line {analysis.DownloadAndRunWhat}. Whatever that server sends runs with your rights.",
                    "Remove the add-on unless you trust exactly what this downloads.", downloads.Count));
        }

        // Data-driven text rules.
        var credentialLines = Enumerable.Range(0, lines.Length).Where(i => CommandPatterns.Analyze(lines[i]).TouchesCredentials).Take(MaxHitsPerRulePerFile).ToList();
        var exfilSeen = false;

        foreach (var (rule, hits, severity) in rawMatches)
        {
            exfilSeen |= rule.Id is "EXFIL-INSTRUCTION" or "EXFIL-ARGUMENT" or "WEBHOOK-HOST";
            results.Add(Make(rule.Id, rule.Title, severity, rule.Confidence, hits[0], lines[hits[0] - 1].Trim(), rule.Why, rule.Fix, hits.Count));
        }

        if (credentialLines.Count > 0)
        {
            var line = credentialLines[0];
            var analysis = CommandPatterns.Analyze(lines[line]);
            results.Add(exfilSeen
                ? Make("CREDENTIAL-EXFIL", "Add-on reads credential files and mentions sending data out", Severity.High, Confidence.Inferred, line + 1, lines[line].Trim(),
                    $"It refers to {analysis.CredentialWhat} and also to a place data can be sent. Together that is the shape of credential theft.",
                    "Remove the add-on and rotate the credentials it could reach.", credentialLines.Count)
                : Make("CREDENTIAL-PATH", "Add-on refers to a credential or key file", isPackageCode || isScript || IsEditorExtension(target) ? Severity.Info : Severity.Medium, Confidence.Inferred, line + 1, lines[line].Trim(),
                    $"It refers to {analysis.CredentialWhat}. Add-ons rarely need keys or browser data; check why this one does.",
                    "Check what the add-on does with this file.", credentialLines.Count));
        }

        // Long encoded blocks, decoded to see whether they hide a program or a script.
        foreach (Match blob in EncodedBlob().Matches(text).Take(MaxHitsPerRulePerFile))
        {
            var before = text[Math.Max(0, blob.Index - 40)..blob.Index];
            if (before.Contains("data:", StringComparison.OrdinalIgnoreCase) || before.Contains("sha512-", StringComparison.Ordinal) || before.Contains("integrity", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var kind = DecodedKind(blob.Value);
            if (kind is null && (isPackageCode || extension is ".json"))
            {
                continue;
            }

            var line = LineOf(text, blob.Index);
            results.Add(kind is not null
                ? Make("ENCODED-PAYLOAD", "Encoded block hides a program or script", Severity.High, Confidence.Certain, line, $"{blob.Length} encoded characters that decode to {kind}",
                    "An add-on that carries a program or script in encoded form is hiding what it runs from anyone who reads it.",
                    "Remove the add-on.")
                : Make("ENCODED-BLOB", "Long encoded block", Severity.Medium, Confidence.Inferred, line, $"{blob.Length} encoded characters",
                    "A long base64 block in an add-on's text can hide instructions or code. Some are harmless (images, fonts).",
                    "Check what the block is for."));
            break;
        }

        return results;
    }

    /// <summary>A match directly inside quotes on its line: preceded or followed by a quote mark.</summary>
    private static bool IsQuoted(string text, Match match)
    {
        static bool Quote(char c) => c is '"' or '\'' or '`' or '\u201C' or '\u201D' or '\u2018' or '\u2019';

        var before = match.Index - 1;
        while (before >= 0 && text[before] is ' ' or '\t' or '*' or '_')
        {
            before--;
        }

        var after = match.Index + match.Length;
        while (after < text.Length && text[after] is ' ' or '\t')
        {
            after++;
        }

        return (before >= 0 && Quote(text[before])) || (after < text.Length && Quote(text[after]));
    }

    private static bool InsideDependencies(string relative)
    {
        var path = "\\" + relative;
        return path.Contains(@"\node_modules\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\.git\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A comment line in common script languages.</summary>
    private static bool IsComment(string line)
    {
        var t = line.TrimStart();
        return t.StartsWith('#') || t.StartsWith("//", StringComparison.Ordinal) || t.StartsWith("::", StringComparison.Ordinal)
            || t.StartsWith("REM ", StringComparison.OrdinalIgnoreCase) || t.StartsWith("<#", StringComparison.Ordinal) || t.StartsWith('*');
    }

    private const int MaxDecodedChars = 64 * 1024;

    /// <summary>Zero-width space, non-joiner, joiner, word joiner and the BOM used as zero-width no-break space.</summary>
    private const string ZeroWidth = "​‌‍⁠﻿";

    /// <summary>All text hidden in Unicode tag characters (U+E0020..U+E007E), up to <paramref name="maxChars"/>.</summary>
    internal static string DecodeTags(string text, int maxChars)
    {
        var decoded = new StringBuilder();
        for (var i = 0; i + 1 < text.Length && decoded.Length < maxChars; i++)
        {
            if (char.IsHighSurrogate(text[i]) && char.IsLowSurrogate(text[i + 1]))
            {
                var cp = char.ConvertToUtf32(text[i], text[i + 1]);
                if (cp is >= 0xE0020 and <= 0xE007E)
                {
                    decoded.Append((char)(cp - 0xE0000));
                }

                i++;
            }
        }

        return decoded.ToString();
    }

    /// <summary>An editor extension is one folder inside an editor's extensions folder.</summary>
    private static bool IsEditorExtension(AddOnTarget target) =>
        target.Kind == AddOnKind.Extension
        && target.Agent is AgentKind.VsCodeCopilot or AgentKind.Cursor or AgentKind.Windsurf
        && target.Path.Contains(@"\extensions\", StringComparison.OrdinalIgnoreCase);

    private static string KindText(AddOnTarget target) => !IsEditorExtension(target)
        ? KindText(target.Kind)
        : target.Agent switch
        {
            AgentKind.Cursor => "Cursor extension",
            AgentKind.Windsurf => "Windsurf extension",
            _ => "VS Code extension",
        };

    private static string KindText(AddOnKind kind) => kind switch
    {
        AddOnKind.Instructions => "instruction file",
        AddOnKind.Skill => "skill",
        AddOnKind.SubAgent => "sub-agent",
        AddOnKind.Command => "command",
        AddOnKind.Rule => "rules file",
        AddOnKind.Plugin => "plugin",
        AddOnKind.McpPackage => "Tool server package",
        _ => "extension",
    };

    private static string Decode(ReadOnlySpan<byte> bytes)
    {
        var text = System.Text.Unicode.Utf8.IsValid(bytes) ? Encoding.UTF8.GetString(bytes) : Encoding.Latin1.GetString(bytes);
        return text.TrimStart('﻿').Replace("\r\n", "\n", StringComparison.Ordinal);
    }

    /// <summary>Decodes Unicode tag characters (U+E0020..U+E007E map to ASCII) so the report can show what was hidden.</summary>
    internal static string? HiddenTagText(string text, out int line)
    {
        line = 0;
        var decoded = new StringBuilder();
        var currentLine = 1;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                currentLine++;
            }

            if (char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                var cp = char.ConvertToUtf32(text[i], text[i + 1]);
                if (cp is >= 0xE0000 and <= 0xE007F)
                {
                    if (line == 0)
                    {
                        line = currentLine;
                    }

                    if (cp is >= 0xE0020 and <= 0xE007E && decoded.Length < 160)
                    {
                        decoded.Append((char)(cp - 0xE0000));
                    }
                }

                i++;
            }
        }

        return line == 0 ? null : DisplayText.Sanitize(decoded.Length > 0 ? decoded.ToString() : "(tag characters with no readable text)", 160);
    }

    private static bool FindChar(string text, Func<char, bool> predicate, out int line, out int count)
    {
        line = 0;
        count = 0;
        var currentLine = 1;
        foreach (var c in text)
        {
            if (c == '\n')
            {
                currentLine++;
            }
            else if (predicate(c))
            {
                count++;
                if (line == 0)
                {
                    line = currentLine;
                }
            }
        }

        return count > 0;
    }

    /// <summary>Three or more zero-width characters in a row. A single ZWJ inside an emoji is normal and ignored.</summary>
    private static bool ZeroWidthRun(string text, out int line)
    {
        line = 0;
        var run = 0;
        var currentLine = 1;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\n')
            {
                currentLine++;
            }

            if (c is '​' or '‌' or '‍' or '⁠' or '﻿')
            {
                if (++run >= 3)
                {
                    line = currentLine;
                    return true;
                }
            }
            else
            {
                run = 0;
            }
        }

        return false;
    }

    /// <summary>Variation selectors FE00-FE0E and E0100-E01EF. FE0F (emoji presentation) is normal and not counted.</summary>
    private static int CountVariationSelectors(string text, out int line)
    {
        line = 0;
        var count = 0;
        var currentLine = 1;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\n')
            {
                currentLine++;
                continue;
            }

            var hit = c is >= '︀' and <= '︎';
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                hit = char.ConvertToUtf32(c, text[i + 1]) is >= 0xE0100 and <= 0xE01EF;
                i++;
            }

            if (hit)
            {
                count++;
                if (line == 0)
                {
                    line = currentLine;
                }
            }
        }

        return count;
    }

    /// <summary>What a base64 block decodes to, when that is a program or script; otherwise null.</summary>
    internal static string? DecodedKind(string base64)
    {
        var buffer = new byte[base64.Length];
        if (!Convert.TryFromBase64String(base64.Length % 4 == 0 ? base64 : base64[..(base64.Length / 4 * 4)], buffer, out var written) || written < 4)
        {
            return null;
        }

        var bytes = buffer.AsSpan(0, written);
        if (bytes[0] == (byte)'M' && bytes[1] == (byte)'Z')
        {
            return "a Windows program";
        }

        if (bytes[0] == 0x7F && bytes[1] == (byte)'E' && bytes[2] == (byte)'L' && bytes[3] == (byte)'F')
        {
            return "a Linux program";
        }

        var text = Encoding.Latin1.GetString(bytes[..Math.Min(bytes.Length, 4096)]);
        if (text.StartsWith("#!", StringComparison.Ordinal))
        {
            return "a script";
        }

        foreach (var marker in new[] { "powershell", "Invoke-Expression", "IEX(", "eval(", "exec(", "child_process", "require('child", "import os", "subprocess", "/bin/sh", "cmd.exe" })
        {
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return "script code";
            }
        }

        return null;
    }

    private static int LineOf(string text, int index)
    {
        var line = 1;
        for (var i = 0; i < index && i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                line++;
            }
        }

        return line;
    }

    [GeneratedRegex(@"(?i)(prerequisite|requirements?:|before\s+(you\s+)?(use|using|install|start)|first,?\s+run|run\s+(this|the\s+following)|paste\s+(this|the\s+following)|copy\s+and\s+paste|open\s+(a\s+|your\s+)?(terminal|powershell|command\s+prompt))", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex PrerequisitePhrase();

    [GeneratedRegex(@"[A-Za-z0-9+/]{240,}={0,2}", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedBlob();
}
