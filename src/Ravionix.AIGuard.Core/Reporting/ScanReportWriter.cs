using System.Text.Encodings.Web;
using System.Text.Json;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Risk;

namespace Ravionix.AIGuard.Core.Reporting;

/// <summary>
/// Writes a scan result as JSON or plain text. Everything written has already been masked and
/// sanitised when the finding was built; the JSON encoder also escapes HTML-significant characters, so
/// the output can be embedded in the HTML report (M6) without becoming markup.
/// </summary>
public static class ScanReportWriter
{
    /// <summary>
    /// The whole-machine report: every agent, cross-agent findings, and the Claude Code detail. The user's
    /// folder is written as %USERPROFILE% (<see cref="ExportPaths"/>).
    /// </summary>
    public static void WriteJson(Stream output, MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        using var buffer = new MemoryStream();
        WriteJsonCore(buffer, result);
        ExportPaths.Write(output, buffer, result.ClaudeCode.Model.Environment.UserProfile);
    }

    private static void WriteJsonCore(Stream output, MachineScanResult result)
    {

        using (var writer = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.Default }))
        {
            writer.WriteStartObject();
            writer.WriteString("product", Product.DisplayName);
            writer.WriteNumber("processesSeen", result.ProcessesSeen);

            // F25: what the scan covered and what it did not.
            if (result.Scope.IsKnown)
            {
                writer.WriteStartObject("scope");
                writer.WriteString("type", result.Scope.Type.ToString());
                writer.WriteString("started", result.Scope.Started.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                writer.WriteNumber("seconds", Math.Round(result.Scope.Duration.TotalSeconds, 1));
                writer.WriteNumber("pausedOnBatterySeconds", Math.Round(result.Scope.PausedFor.TotalSeconds, 1));

                writer.WriteStartArray("searched");
                foreach (var searched in result.Scope.Searched)
                {
                    writer.WriteStringValue(searched);
                }

                writer.WriteEndArray();
                writer.WriteStartArray("notSearched");
                foreach (var left in result.Scope.Left)
                {
                    writer.WriteStartObject();
                    writer.WriteString("what", left.What);
                    writer.WriteString("why", left.Why);
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
                writer.WriteEndObject();
            }

            // F8: where each agent is installed. Paths under the user folder are written as %USERPROFILE%.
            writer.WriteStartArray("installs");
            foreach (var install in result.Installs)
            {
                writer.WriteStartObject();
                writer.WriteString("agent", install.Agent.ToString());
                writer.WriteString("state", install.State.ToString());
                writer.WriteString("path", install.ExportPath);
                writer.WriteString("version", install.Version);
                writer.WriteString("detail", install.Detail);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();

            // F8 step 3: AI tools found by their install markers, not checked yet.
            writer.WriteStartArray("otherAiTools");
            foreach (var tool in result.OtherTools)
            {
                writer.WriteStartObject();
                writer.WriteString("name", tool.Name);
                writer.WriteString("path", tool.Path);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();

            writer.WriteStartArray("agents");
            foreach (var agent in result.Agents)
            {
                writer.WriteStartObject();
                writer.WriteString("agent", agent.Agent.ToString());
                writer.WriteString("name", agent.Name);
                writer.WriteBoolean("detected", agent.Detected);
                writer.WriteString("version", agent.Version);
                writer.WriteString("approval", agent.ApprovalSummary);
                writer.WriteNumber("mcpServers", agent.Servers.Count);
                writer.WriteStartArray("evidence");
                foreach (var evidence in agent.Evidence)
                {
                    writer.WriteStartObject();
                    writer.WriteString("what", evidence.What);
                    writer.WriteString("path", evidence.Path);
                    writer.WriteString("confidence", evidence.Confidence.ToString());
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
                writer.WriteStartArray("running");
                foreach (var process in agent.Running)
                {
                    writer.WriteStartObject();
                    writer.WriteNumber("pid", process.ProcessId);
                    writer.WriteString("image", process.ImageName);
                    writer.WriteString("path", process.ImagePath);
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
                writer.WriteEndObject();
            }

            writer.WriteEndArray();

            writer.WriteStartArray("findings");
            foreach (var finding in result.AllFindings)
            {
                WriteFinding(writer, finding);
            }

            writer.WriteEndArray();

            if (result.AddOnStats is { } stats)
            {
                writer.WriteStartObject("addOns");
                writer.WriteNumber("checked", stats.Targets);
                writer.WriteNumber("filesInspected", stats.FilesInspected);
                writer.WriteNumber("binariesNotInspected", stats.BinariesSkipped);
                writer.WriteNumber("filesTooLarge", stats.FilesTooLarge);
                writer.WriteNumber("notFullyInspected", stats.NotFullyInspected);
                writer.WriteEndObject();
            }

            if (result.FakeAppStats is { } fakes)
            {
                writer.WriteStartObject("fakeApps");
                writer.WriteNumber("shortcuts", fakes.Shortcuts);
                writer.WriteNumber("programs", fakes.Programs);
                writer.WriteNumber("installedApps", fakes.InstalledApps);
                writer.WriteNumber("storePackages", fakes.StorePackages);
                writer.WriteNumber("notInspected", fakes.NotInspected);
                writer.WriteEndObject();
            }

            writer.WriteStartArray("notChecked");
            foreach (var line in NotChecked)
            {
                writer.WriteStringValue(line);
            }

            writer.WriteEndArray();

            var report = RiskEngine.Build(result);
            writer.WriteStartObject("rating");
            writer.WriteString("level", report.Rating.ToString());
            writer.WriteString("label", report.RatingLabel);
            writer.WriteString("reason", report.RatingReason);
            writer.WriteString("rule", RatingLabels.Rule);
            writer.WriteEndObject();

            writer.WriteStartArray("items");
            foreach (var item in report.Items)
            {
                WriteItem(writer, item);
            }

            writer.WriteEndArray();

            writer.WriteStartArray("cannotSee");
            foreach (var limit in report.CannotSee)
            {
                writer.WriteStartObject();
                writer.WriteString("area", limit.Area);
                writer.WriteString("text", limit.Text);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();

            writer.WritePropertyName("claudeCode");
            WriteClaude(writer, result.ClaudeCode);
            writer.WriteEndObject();
        }
    }

    public static void WriteText(TextWriter output, MachineScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        using var buffer = new StringWriter(System.Globalization.CultureInfo.InvariantCulture);
        WriteTextCore(buffer, result);
        output.Write(ExportPaths.Rewrite(buffer.ToString(), result.ClaudeCode.Model.Environment.UserProfile));
    }

    private static void WriteTextCore(TextWriter output, MachineScanResult result)
    {

        output.WriteLine($"{Product.DisplayName}: AI agents on this PC");
        if (result.Scope.IsKnown)
        {
            output.WriteLine($"  {result.Scope.TypeName}, started {result.Scope.Started.UtcDateTime.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)} UTC, {result.Scope.TookText}");
            output.WriteLine($"  Searched: {string.Join("; ", result.Scope.Searched)}");
            foreach (var left in result.Scope.Left)
            {
                output.WriteLine($"  Not searched: {left.What}. {left.Why}");
            }
        }

        output.WriteLine($"  Claude Code: version {result.ClaudeCode.Model.Installation.EffectiveVersion?.ToString() ?? "unknown"}");
        foreach (var agent in result.Agents.Where(a => a.Detected))
        {
            var running = agent.Running.Count > 0 ? ", running now" : string.Empty;
            output.WriteLine($"  {agent.Name}: {(agent.Version is null ? "found" : $"version {agent.Version}")}{running}, {agent.Servers.Count} tool server(s)");
            if (agent.ApprovalSummary is not null)
            {
                output.WriteLine($"      {agent.ApprovalSummary}");
            }
        }

        foreach (var install in result.Installs.Where(i => i.State == InstallState.SettingsOnly))
        {
            output.WriteLine($"  {CrossAgentRules.Display(install.Agent)}: not installed, only old settings left at {install.ExportPath}");
        }

        var missing = result.Agents.Where(a => !a.Detected).Select(a => a.Name).ToList();
        if (missing.Count > 0)
        {
            output.WriteLine($"  Not found: {string.Join(", ", missing)}");
        }

        var report = RiskEngine.Build(result);
        output.WriteLine();
        output.WriteLine($"Overall: {report.RatingLabel}");
        output.WriteLine($"  {report.RatingReason}");
        output.WriteLine($"  ({RatingLabels.Rule})");
        output.WriteLine();
        WriteText(output, result.ClaudeCode, header: false, findings: false);

        if (result.AddOnStats is { } stats)
        {
            output.WriteLine($"Add-ons: {stats.Targets} checked, {stats.FilesInspected} text files read, {stats.BinariesSkipped} binary files not inspected, {stats.FilesTooLarge} too large, {stats.NotFullyInspected} not fully inspected");
        }

        if (result.FakeAppStats is { } fakes)
        {
            output.WriteLine($"AI app check: {fakes.Shortcuts} shortcuts, {fakes.Programs} programs, {fakes.InstalledApps} installed apps and {fakes.StorePackages} Store apps using an AI name; {fakes.NotInspected} not fully checked");
        }

        if (result.SecretFindings.Count > 0)
        {
            output.WriteLine($"Secrets in plain text ({result.SecretFindings.Count}); also checked {result.SecretFilesChecked.Count} .env, profile and package-manager file(s)");
            output.WriteLine();
        }

        foreach (var item in report.Items)
        {
            WriteItemText(output, item);
        }

        output.WriteLine("What this scan can't see:");
        foreach (var limit in report.CannotSee)
        {
            output.WriteLine($"  - {limit.Area}: {limit.Text}");
        }

        output.WriteLine();
        var counts = result.AllFindings.GroupBy(f => f.Severity).ToDictionary(g => g.Key, g => g.Count());
        output.WriteLine($"All agents: High {counts.GetValueOrDefault(Severity.High)}, Medium {counts.GetValueOrDefault(Severity.Medium)}, Info {counts.GetValueOrDefault(Severity.Info)}, OK {counts.GetValueOrDefault(Severity.Ok)}");
    }

    public static void WriteJson(Stream output, ClaudeScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.Default }))
        {
            WriteClaude(writer, result);
        }

        ExportPaths.Write(output, buffer, result.Model.Environment.UserProfile);
    }

    private static void WriteClaude(Utf8JsonWriter writer, ClaudeScanResult result)
    {
        writer.WriteStartObject();
        writer.WriteString("agent", "ClaudeCode");

        writer.WriteStartObject("installation");
        writer.WriteString("version", result.Model.Installation.EffectiveVersion?.ToString());
        writer.WriteString("basis", result.Model.Installation.Basis);
        writer.WriteStartArray("copies");
        foreach (var copy in result.Model.Installation.Copies)
        {
            writer.WriteStartObject();
            writer.WriteString("kind", copy.Kind.ToString());
            writer.WriteString("path", copy.Path);
            writer.WriteString("version", copy.Version?.ToString());
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
        writer.WriteEndObject();

        writer.WriteStartArray("postures");
        foreach (var posture in result.Postures)
        {
            writer.WriteStartObject();
            writer.WriteString("project", posture.Project);
            writer.WriteString("effectiveMode", posture.EffectiveMode);
            writer.WriteString("modeSource", posture.ModeSource?.ToString());
            writer.WriteBoolean("modeIsBuiltIn", posture.ModeIsBuiltIn);
            writer.WriteString("approval", posture.Approval.ToString());
            writer.WriteBoolean("sandboxed", posture.Sandboxed);
            writer.WriteNumber("activeHooks", posture.ActiveHooks);
            writer.WriteNumber("mcpServers", posture.McpServers);
            writer.WriteNumber("riskyAllowRules", posture.RiskyAllowRules);
            writer.WriteString("trust", posture.Trust.ToString());
            writer.WriteEndObject();
        }

        writer.WriteEndArray();

        writer.WriteStartArray("findings");
        foreach (var finding in result.Findings)
        {
            WriteFinding(writer, finding);
        }

        writer.WriteEndArray();

        writer.WriteStartArray("inventory");
        foreach (var item in result.Model.Inventory)
        {
            writer.WriteStartObject();
            writer.WriteString("kind", item.Kind.ToString());
            writer.WriteString("name", item.Name);
            writer.WriteString("path", item.Path);
            writer.WriteString("scope", item.Scope.ToString());
            writer.WriteNumber("size", item.Size);
            writer.WriteString("sha256", item.Sha256);
            foreach (var (key, value) in item.Attributes)
            {
                writer.WriteString(key, value);
            }

            writer.WriteEndObject();
        }

        writer.WriteEndArray();

        writer.WriteStartArray("notChecked");
        foreach (var line in NotChecked)
        {
            writer.WriteStringValue(line);
        }

        writer.WriteEndArray();

        writer.WriteEndObject();
    }

    /// <summary>The "what this scan can't see" box. Shown in every report so "no findings" is never read as "all clear".</summary>
    public static IReadOnlyList<string> NotChecked { get; } = ScanLimits.Default.Select(l => $"{l.Area}: {l.Text}").ToList();


    public static void WriteText(TextWriter output, ClaudeScanResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        using var buffer = new StringWriter(System.Globalization.CultureInfo.InvariantCulture);
        WriteText(buffer, result, header: true);
        output.Write(ExportPaths.Rewrite(buffer.ToString(), result.Model.Environment.UserProfile));
    }

    private static void WriteText(TextWriter output, ClaudeScanResult result, bool header, bool findings = true)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);

        output.WriteLine(header ? "Claude Code" : "Claude Code detail");
        output.WriteLine($"  Version: {result.Model.Installation.EffectiveVersion?.ToString() ?? "unknown"} ({result.Model.Installation.Basis})");
        foreach (var posture in result.Postures)
        {
            output.WriteLine($"  {posture.Project ?? "User settings"}: mode {posture.EffectiveMode}{(posture.ModeIsBuiltIn ? " (not set: Claude Code's built-in start mode)" : string.Empty)}, approval {posture.Approval}, hooks {posture.ActiveHooks}, tool servers {posture.McpServers}, risky allow rules {posture.RiskyAllowRules}, sandboxed {(posture.Sandboxed ? "yes" : "no")}");
        }

        output.WriteLine();
        foreach (var finding in result.Findings.Where(f => findings && f.Severity > Severity.Ok))
        {
            WriteFindingText(output, finding);
        }

        if (header)
        {
            var counts = result.Findings.GroupBy(f => f.Severity).ToDictionary(g => g.Key, g => g.Count());
            output.WriteLine($"High {counts.GetValueOrDefault(Severity.High)}, Medium {counts.GetValueOrDefault(Severity.Medium)}, Info {counts.GetValueOrDefault(Severity.Info)}, OK {counts.GetValueOrDefault(Severity.Ok)}");
        }
    }

    /// <summary>One merged item: what we found, where, why it matters and what you can do.</summary>
    private static void WriteItemText(TextWriter output, RiskItem item)
    {
        var likely = item.Confidence == Confidence.Inferred ? ", likely" : string.Empty;
        output.WriteLine($"[{item.Severity}{likely}] {item.Title}  ({item.RuleId})");
        output.WriteLine($"  What we found:   {item.WhatWeFound}");
        foreach (var source in item.Sources)
        {
            output.WriteLine($"  Where:           {source.Location}");
            if (!string.IsNullOrEmpty(source.Evidence) && item.Sources.Count > 1)
            {
                output.WriteLine($"                   {source.Evidence}");
            }
        }

        output.WriteLine($"  Why it matters:  {item.WhyItMatters}");
        if (item.Background is not null)
        {
            output.WriteLine($"  More detail:     {item.Background}");
        }

        if (item.Project is not null)
        {
            output.WriteLine($"  Project folder:  {item.Project}");
        }

        if (item.CopyFolders.Count > 0)
        {
            output.WriteLine($"  Also in copies:  {string.Join("; ", item.CopyFolders)}");
        }

        if (item.ProgramNotInstalled)
        {
            output.WriteLine("  Program not installed: The program is not installed, so these settings do nothing until it is installed again.");
        }

        output.WriteLine($"  What you can do: {item.WhatYouCanDo}");
        var guided = GuidedFixes.For(item);
        output.WriteLine("  How to fix it by hand:");
        for (var i = 0; i < guided.Steps.Count; i++)
        {
            output.WriteLine($"    {i + 1}. {guided.Steps[i]}");
        }

        if (guided.CopyText is { } copy)
        {
            output.WriteLine($"    To copy: {copy}");
        }

        if (item.AlsoFound.Count > 0)
        {
            output.WriteLine($"  Also found:      {string.Join("; ", item.AlsoFound)}");
        }

        output.WriteLine();
    }

    private static void WriteItem(Utf8JsonWriter writer, RiskItem item)
    {
        writer.WriteStartObject();
        writer.WriteString("ruleId", item.RuleId);
        writer.WriteString("severity", item.Severity.ToString());
        writer.WriteString("confidence", item.Confidence.ToString());
        writer.WriteString("title", item.Title);
        writer.WriteString("whatWeFound", item.WhatWeFound);
        writer.WriteString("whyItMatters", item.WhyItMatters);
        if (item.Background is not null)
        {
            writer.WriteString("moreDetail", item.Background);
        }

        if (item.Project is not null)
        {
            writer.WriteString("projectFolder", item.Project);
        }

        if (item.CopyFolders.Count > 0)
        {
            writer.WriteStartArray("alsoInCopies");
            foreach (var copy in item.CopyFolders)
            {
                writer.WriteStringValue(copy);
            }

            writer.WriteEndArray();
        }

        if (item.ProgramNotInstalled)
        {
            writer.WriteBoolean("programNotInstalled", true);
        }

        writer.WriteString("whatYouCanDo", item.WhatYouCanDo);
        writer.WriteString("fileLocation", item.CopyPath);
        var guided = GuidedFixes.For(item);
        writer.WriteStartObject("guidedFix");
        writer.WriteString("kind", guided.Kind);
        writer.WriteStartArray("steps");
        foreach (var step in guided.Steps)
        {
            writer.WriteStringValue(step);
        }

        writer.WriteEndArray();
        writer.WriteString("copy", guided.CopyText);
        writer.WriteEndObject();
        writer.WriteStartArray("sources");
        foreach (var source in item.Sources)
        {
            writer.WriteStartObject();
            writer.WriteString("path", source.Location.Path);
            writer.WriteString("key", source.Location.Key);
            writer.WriteString("agent", source.Agent.ToString());
            writer.WriteString("ruleId", source.RuleId);
            writer.WriteString("evidence", source.Evidence);
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
        writer.WriteStartArray("alsoFound");
        foreach (var also in item.AlsoFound)
        {
            writer.WriteStringValue(also);
        }

        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteFindingText(TextWriter output, Finding finding)
    {
        output.WriteLine($"[{finding.Severity}] {finding.Title}  ({finding.RuleId})");
        output.WriteLine($"  Where: {finding.Location}");
        foreach (var related in finding.RelatedLocations)
        {
            output.WriteLine($"   also: {related}");
        }

        if (!string.IsNullOrEmpty(finding.Evidence))
        {
            output.WriteLine($"  Found: {finding.Evidence}");
        }

        output.WriteLine($"  Why:   {finding.Why}");
        output.WriteLine($"  Fix:   {finding.Fix}");
        if (finding.Guard is { } guard)
        {
            output.WriteLine($"  Guard: {guard.Kind}: {guard.Rule}");
        }

        output.WriteLine();
    }

    private static void WriteFinding(Utf8JsonWriter writer, Finding finding)
    {
        writer.WriteStartObject();
        writer.WriteString("ruleId", finding.RuleId);
        writer.WriteString("agent", finding.Agent.ToString());
        writer.WriteString("severity", finding.Severity.ToString());
        writer.WriteString("title", finding.Title);
        writer.WriteString("path", finding.Location.Path);
        writer.WriteString("key", finding.Location.Key);
        writer.WriteString("evidence", finding.Evidence);
        writer.WriteString("why", finding.Why);
        writer.WriteString("fix", finding.Fix);
        writer.WriteString("confidence", finding.Confidence.ToString());
        writer.WriteString("scope", finding.Scope?.ToString());
        writer.WriteString("project", finding.Project);
        if (finding.RelatedLocations.Count > 0)
        {
            writer.WriteStartArray("alsoAt");
            foreach (var related in finding.RelatedLocations)
            {
                writer.WriteStringValue(related.ToString());
            }

            writer.WriteEndArray();
        }

        if (finding.Guard is { } guard)
        {
            writer.WriteStartObject("guard");
            writer.WriteString("kind", guard.Kind.ToString());
            writer.WriteString("rule", guard.Rule);
            writer.WriteString("where", guard.Where);
            writer.WriteEndObject();
        }

        writer.WriteEndObject();
    }
}
