using System.Text;
using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.Secrets;

/// <summary>A secret and where it was found. Still holds no secret: only the masked form and fingerprint.</summary>
public sealed record LocatedSecret(SecretHit Hit, FindingLocation Location, AgentKind Agent, ConfigScope? Scope, string? Project)
{
    /// <summary>
    /// A token the app keeps in its own settings file by design (OpenClaw's channel and gateway tokens, F8 step
    /// 3): reported as Info, not as a leaked key.
    /// </summary>
    public bool OwnSettings { get; init; }
}

/// <summary>
/// Runs the detector over everything the scanner has already been allowed to read: every string value
/// of a parsed config (so each hit has an exact key path), or the lines of a text file such as .env or
/// a shell profile. It never opens a file itself except through <see cref="SafeFileReader"/>.
/// </summary>
public static class SecretSweep
{
    private const int MaxDepth = 64;
    private const int MaxStrings = 50_000;

    /// <summary>Every string value (and property name) under <paramref name="root"/>, with its JSON pointer.</summary>
    public static List<LocatedSecret> Json(
        SecretDetector detector,
        JsonElement root,
        string path,
        string? keyPrefix,
        string basePointer,
        AgentKind agent,
        ConfigScope? scope,
        string? project)
    {
        ArgumentNullException.ThrowIfNull(detector);

        var found = new List<LocatedSecret>();
        var budget = MaxStrings;
        var stack = new Stack<(JsonElement Element, string Pointer, int Depth)>();
        stack.Push((root, basePointer, 0));

        while (stack.Count > 0 && budget > 0)
        {
            var (element, pointer, depth) = stack.Pop();
            if (depth > MaxDepth)
            {
                continue;
            }

            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    budget--;
                    foreach (var hit in detector.Scan(element.GetString() ?? string.Empty))
                    {
                        found.Add(new LocatedSecret(hit, new FindingLocation(path, (keyPrefix ?? string.Empty) + pointer), agent, scope, project));
                    }

                    break;

                case JsonValueKind.Object:
                    foreach (var property in element.EnumerateObject())
                    {
                        var child = JsonPointer.Append(pointer, property.Name);

                        // Context matters to the generic rule ("API_KEY": "..."), so scan name and value together
                        // as a one-line assignment as well as the value alone.
                        if (property.Value.ValueKind == JsonValueKind.String)
                        {
                            budget--;
                            foreach (var hit in detector.Scan($"{property.Name} = \"{property.Value.GetString()}\""))
                            {
                                found.Add(new LocatedSecret(hit, new FindingLocation(path, (keyPrefix ?? string.Empty) + child), agent, scope, project));
                            }

                            continue;
                        }

                        stack.Push((property.Value, child, depth + 1));
                    }

                    break;

                case JsonValueKind.Array:
                    var index = 0;
                    foreach (var item in element.EnumerateArray())
                    {
                        stack.Push((item, JsonPointer.Append(pointer, index++), depth + 1));
                    }

                    break;
            }
        }

        return Distinct(found);
    }

    /// <summary>A text file (.env, profile, .npmrc), located by line.</summary>
    public static List<LocatedSecret> Text(SecretDetector detector, ReadOnlyMemory<byte> utf8, string path, AgentKind agent, ConfigScope? scope, string? project)
    {
        ArgumentNullException.ThrowIfNull(detector);

        if (!System.Text.Unicode.Utf8.IsValid(utf8.Span))
        {
            // Profiles are sometimes saved as UTF-16 or ANSI; read them leniently rather than skip them.
            utf8 = Encoding.UTF8.GetBytes(Encoding.Latin1.GetString(utf8.Span));
        }

        var text = Encoding.UTF8.GetString(utf8.Span).TrimStart('﻿');
        return detector.Scan(text)
            .Select(hit => new LocatedSecret(hit, new FindingLocation(path, $"line {hit.Line}"), agent, scope, project))
            .ToList();
    }

    private static List<LocatedSecret> Distinct(List<LocatedSecret> found) =>
        found.GroupBy(f => (f.Hit.Fingerprint, f.Location.Key))
            .Select(g => g.OrderBy(f => f.Hit.RuleId == "generic-api-key" ? 1 : 0).First())
            .ToList();
}

/// <summary>Turns located secrets into findings, one per distinct value, with every place it appears.</summary>
public static class SecretFindings
{
    /// <summary>
    /// F8.2a: what kind of secret, and how bad, from where it sits.
    /// A token inside a command the user approved (a permission rule) is High. A secret in a project folder's
    /// own file is "Secret key stored in a project file": Medium, or High for a live production key (Anthropic,
    /// a live sk_/rk_ key). A test-mode key is Medium. The name comes from the variable it is assigned to when
    /// the pattern's own name would be wrong (a Clerk sk_test_ key matches the Stripe pattern).
    /// </summary>
    public static IEnumerable<Finding> From(IEnumerable<LocatedSecret> secrets, bool envReadDenied = false)
    {
        ArgumentNullException.ThrowIfNull(secrets);

        foreach (var group in secrets.GroupBy(s => s.Hit.Fingerprint))
        {
            // A place that does not look like a backup is named first (F8.2a).
            var ordered = group.OrderBy(s => s.Hit.RuleId == "generic-api-key" ? 1 : 0)
                .ThenBy(s => Projects.ProjectFinder.LooksLikeBackup(s.Location.Path))
                .ThenBy(s => s.Location.Path, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var first = ordered[0];
            var hit = first.Hit;
            var generic = hit.RuleId == "generic-api-key";
            var inProject = ordered.Any(s => s.Scope is ConfigScope.Project or ConfigScope.Local);

            var inCommand = ordered.Any(s => s.Location.Key?.StartsWith("/permissions/", StringComparison.Ordinal) == true);
            var inProjectFile = !inCommand && ordered.All(s => s.Scope is ConfigScope.Project or ConfigScope.Local);
            var name = Name(hit);
            var own = ordered.All(s => s.OwnSettings);
            var severity = hit.ChecksumFailed || own ? Severity.Info
                : inCommand ? Severity.High
                : hit.TestMode ? Severity.Medium
                : inProjectFile ? (hit.Live ? Severity.High : Severity.Medium)
                : generic ? Severity.Medium : Severity.High;
            var where = ordered.Count > 1 ? $" It appears in {ordered.Count} places." : string.Empty;
            var envFile = ordered.Any(s => Path.GetFileName(s.Location.Path).StartsWith(".env", StringComparison.OrdinalIgnoreCase));

            yield return new Finding
            {
                RuleId = "SEC-" + hit.RuleId,
                Agent = first.Agent,
                Severity = severity,
                Title = hit.ChecksumFailed
                    ? $"{hit.Provider}-shaped value that fails GitHub's checksum"
                    : own ? "A sign-in token is stored in the app's own settings"
                    : inCommand ? "A password or token is saved inside a command you approved"
                    : inProjectFile ? "Secret key stored in a project file"
                    : $"{name} stored in plain text",
                Location = first.Location,
                RelatedLocations = ordered.Skip(1).Select(s => s.Location).Distinct().ToList(),
                Evidence = $"{hit.Masked}  (fingerprint {hit.Fingerprint})",
                Why = hit.ChecksumFailed
                    ? "This looks like a GitHub token but its built-in checksum does not match, so it is almost certainly a placeholder or test value."
                    : own
                        ? "The app keeps this token in its own settings file, which is where it belongs. Anything that runs as you can read it, so keep the folder private: don't sync or share it." + where
                    : inCommand
                        ? "Claude Code keeps approved commands in plain text, so anyone or anything that reads this file gets the token." + where
                        : (generic
                            ? "This looks like a key or password written in plain text."
                            : $"A {name} is written in plain text.")
                          + " Any program running as you can read this file, including AI agents and the npm worms that went after AI tools' config files in 2025-26."
                          + (inProjectFile || inProject ? " It sits in a project folder, so it can also end up in git or be shared with the code." : string.Empty)
                          + (envFile && envReadDenied ? " Claude Code is blocked from reading it, but other tools may not be." : string.Empty)
                          + where,
                Fix = hit.ChecksumFailed
                    ? "Nothing to do if it is a placeholder."
                    : "Move the secret out of the file: store it in Windows Credential Manager (or a user environment variable) and reference it by name, for example ${NAME} in tool server configs. Then rotate the key with the provider, because anything that could read this file may already have it.",
                Confidence = generic ? Confidence.Inferred : Confidence.Certain,
                Scope = first.Scope,
                Project = first.Project,
                Guard = hit.ChecksumFailed ? null : new GuardHint(GuardKind.RemoveEntry, "Move this secret to Windows Credential Manager and rotate it", first.Location.ToString()),
            };
        }
    }

    /// <summary>
    /// What to call it: the variable says whose key it is when the pattern cannot tell (Clerk and Stripe secret
    /// keys share sk_test_ and sk_live_), and a test-mode key says so.
    /// </summary>
    internal static string Name(SecretHit hit)
    {
        var variable = hit.Variable?.ToUpperInvariant() ?? string.Empty;
        var name = variable.Contains("CLERK", StringComparison.Ordinal) ? "Clerk secret key"
            : variable.Contains("STRIPE", StringComparison.Ordinal) ? "Stripe secret key"
            : hit.Provider;
        return hit.TestMode ? $"{name} (test mode)" : name;
    }

    /// <summary>
    /// Name-based "looks secret" findings (CC-ENV-SECRET, *-MCP-PLAINTEXT-ENV) are dropped when the
    /// pattern check already reported a secret at or under the same key, so one value is not reported twice.
    /// </summary>
    public static IEnumerable<Finding> WithoutDuplicates(IEnumerable<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var list = findings.ToList();
        var secretLocations = list.Where(f => f.RuleId.StartsWith("SEC-", StringComparison.Ordinal))
            .SelectMany(f => f.RelatedLocations.Append(f.Location))
            .ToList();

        return list.Where(f =>
            !(f.RuleId.EndsWith("ENV-SECRET", StringComparison.Ordinal) || f.RuleId.EndsWith("ENV-SECRET-PROJECT", StringComparison.Ordinal) || f.RuleId.EndsWith("MCP-PLAINTEXT-ENV", StringComparison.Ordinal))
            || !secretLocations.Any(s => string.Equals(s.Path, f.Location.Path, StringComparison.OrdinalIgnoreCase)
                && (s.Key ?? string.Empty).StartsWith(f.Location.Key ?? string.Empty, StringComparison.Ordinal)));
    }
}
