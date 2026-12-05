using System.Text.Json;
using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Json;

namespace Ravionix.AIGuard.Core.ClaudeCode;

/// <summary>Where an agent got an MCP server definition from. Named for Claude Code's scopes; other agents map onto them.</summary>
public enum McpOrigin
{
    /// <summary>managed-mcp.json.</summary>
    Managed = 0,

    /// <summary>~/.claude.json top-level mcpServers ("user" scope).</summary>
    User = 1,

    /// <summary>~/.claude.json projects.&lt;path&gt;.mcpServers ("local" scope).</summary>
    Local = 2,

    /// <summary>A project file a cloned repo controls (.mcp.json, .cursor/mcp.json, .vscode/mcp.json...).</summary>
    ProjectFile = 3,

    /// <summary>A plugin's .mcp.json.</summary>
    Plugin = 4,
}

/// <summary>
/// One MCP server definition, as written in a config file. Never started: the scanner reads the
/// definition and nothing else (promise 6). Arguments, URLs and helper commands are masked; env and
/// header values are not kept at all, only their names and whether each is a literal.
/// </summary>
public sealed record McpServer
{
    public required string Name { get; init; }

    /// <summary>stdio, http, sse, ws, sdk, or the unrecognised value as written.</summary>
    public required string Transport { get; init; }

    public string? Command { get; init; }

    public IReadOnlyList<string> Args { get; init; } = [];

    public string? Url { get; init; }

    public IReadOnlyList<EnvEntry> Env { get; init; } = [];

    public IReadOnlyList<string> HeaderNames { get; init; } = [];

    /// <summary>Header names whose value is a literal rather than a ${VAR} reference: likely a stored credential.</summary>
    public IReadOnlyList<string> LiteralHeaderNames { get; init; } = [];

    public string? HeadersHelper { get; init; }

    public required McpOrigin Origin { get; init; }

    public required SettingsSource Source { get; init; }

    public required string Key { get; init; }

    /// <summary>Which agent loads this definition.</summary>
    public AgentKind Agent { get; init; } = AgentKind.ClaudeCode;

    /// <summary>Tools the config pre-approves for this server (Cline autoApprove, Roo alwaysAllow, ...).</summary>
    public IReadOnlyList<string> AutoApprovedTools { get; init; } = [];

    /// <summary>The config says to trust this server and skip every confirmation (Gemini CLI trust: true).</summary>
    public bool TrustedWithoutPrompt { get; init; }

    /// <summary>The config marks this server disabled.</summary>
    public bool Disabled { get; init; }

    public FindingLocation Location => Source.At(Key);

    /// <summary>The full command line as shown in a report.</summary>
    public string CommandLine => Command is null ? Url ?? string.Empty : string.Join(' ', new[] { Command }.Concat(Args));

    /// <summary>
    /// What makes two definitions the same server: transport plus command and arguments, or the URL.
    /// Used to deduplicate across agents and, in v1.1, to spot a swapped command behind a familiar name.
    /// </summary>
    public string Identity => Command is not null
        ? $"{Transport}|{Command}|{string.Join('\u001f', Args)}".ToUpperInvariant()
        : $"{Transport}|{Url}".ToUpperInvariant();
}

/// <summary>How a config file spells an MCP server entry.</summary>
public enum McpDialect
{
    /// <summary>Claude Code: no "type" means stdio even with a url (a configuration error).</summary>
    ClaudeCode = 0,

    /// <summary>Every other agent: a url without "type" is a remote server.</summary>
    Generic = 1,
}

/// <summary>
/// Parses an <c>mcpServers</c> object from .mcp.json, ~/.claude.json, managed-mcp.json or a plugin.
/// Schema from https://code.claude.com/docs/en/mcp (no formal schema is published; checked 2026-10-08).
/// </summary>
public static class McpServerParser
{
    public static List<McpServer> Parse(
        JsonElement servers,
        McpOrigin origin,
        SettingsSource source,
        string keyPath,
        int maxListItems,
        List<ParseDiagnostic> diagnostics) =>
        Parse(servers, origin, source, keyPath, maxListItems, diagnostics, McpDialect.ClaudeCode, AgentKind.ClaudeCode);

    public static List<McpServer> Parse(
        JsonElement servers,
        McpOrigin origin,
        SettingsSource source,
        string keyPath,
        int maxListItems,
        List<ParseDiagnostic> diagnostics,
        McpDialect dialect,
        AgentKind agent)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);

        var result = new List<McpServer>();
        if (servers.ValueKind != JsonValueKind.Object)
        {
            diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "Expected an object of tool servers."));
            return result;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var server in servers.EnumerateObject())
        {
            if (result.Count >= maxListItems)
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.Truncated, keyPath, $"More than {maxListItems} servers; the rest were not read."));
                break;
            }

            var serverPointer = JsonPointer.Append(keyPath, server.Name);
            if (!seen.Add(server.Name))
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.DuplicateKey, serverPointer, "This server name appears more than once. Every copy was read."));
            }

            if (DisplayText.ContainsInvisible(server.Name))
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.InvisibleCharacters, serverPointer, "This server name contains invisible characters."));
            }

            if (server.Value.ValueKind != JsonValueKind.Object)
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, serverPointer, "Expected a server object."));
                continue;
            }

            result.Add(ParseOne(server.Name, server.Value, origin, source, serverPointer, maxListItems, diagnostics, dialect) with { Agent = agent });
        }

        return result;
    }

    private static McpServer ParseOne(string name, JsonElement value, McpOrigin origin, SettingsSource source, string keyPath, int maxListItems, List<ParseDiagnostic> diagnostics, McpDialect dialect)
    {
        string? Str(string key) =>
            value.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        // Remote address spellings: url (most), serverUrl (Windsurf), httpUrl (Gemini CLI).
        var url = Str("url") ?? Str("serverUrl") ?? Str("httpUrl");
        var hasUrl = url is not null;
        var type = Str("type") ?? Str("transport");

        // Claude Code reads an entry with no "type" as stdio, even when it has a url. Other agents
        // treat a url as a remote server.
        var transport = type switch
        {
            null when dialect == McpDialect.Generic && hasUrl => "http",
            null => "stdio",
            "streamable-http" or "streamableHttp" => "http",
            _ => DisplayText.Sanitize(type, 32),
        };

        if (type is null && hasUrl && dialect == McpDialect.ClaudeCode)
        {
            diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, keyPath, "This server has a url but no type, which Claude Code treats as a configuration error."));
        }

        var rawCommand = Str("command");
        if (rawCommand is not null && DisplayText.ContainsInvisible(rawCommand))
        {
            diagnostics.Add(new ParseDiagnostic(DiagnosticKind.InvisibleCharacters, JsonPointer.Append(keyPath, "command"), "This command contains invisible characters."));
        }

        var args = new List<string>();
        if (value.TryGetProperty("args", out var argsElement))
        {
            if (argsElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var arg in argsElement.EnumerateArray().Take(maxListItems))
                {
                    var text = arg.ValueKind == JsonValueKind.String ? arg.GetString() ?? string.Empty : arg.GetRawText();
                    if (DisplayText.ContainsInvisible(text))
                    {
                        diagnostics.Add(new ParseDiagnostic(DiagnosticKind.InvisibleCharacters, JsonPointer.Append(keyPath, "args"), "An argument contains invisible characters."));
                    }

                    args.Add(text);
                }
            }
            else
            {
                diagnostics.Add(new ParseDiagnostic(DiagnosticKind.WrongType, JsonPointer.Append(keyPath, "args"), "Expected a list of arguments."));
            }
        }

        var env = new List<EnvEntry>();
        if (value.TryGetProperty("env", out var envElement))
        {
            ClaudeSettingsParser.ParseEnv(env, diagnostics, envElement, source, JsonPointer.Append(keyPath, "env"), maxListItems);
        }

        var headerNames = new List<string>();
        var literalHeaders = new List<string>();
        if (value.TryGetProperty("headers", out var headers) && headers.ValueKind == JsonValueKind.Object)
        {
            foreach (var header in headers.EnumerateObject().Take(maxListItems))
            {
                var headerName = DisplayText.Sanitize(header.Name, 128);
                headerNames.Add(headerName);
                var headerValue = header.Value.ValueKind == JsonValueKind.String ? header.Value.GetString() ?? string.Empty : string.Empty;
                if (headerValue.Length > 0 && !ContainsOnlyReferences(headerValue))
                {
                    literalHeaders.Add(headerName);
                }
            }
        }

        var helper = Str("headersHelper");

        var autoApproved = new List<string>();
        foreach (var listKey in new[] { "autoApprove", "alwaysAllow" })
        {
            if (value.TryGetProperty(listKey, out var list) && list.ValueKind == JsonValueKind.Array)
            {
                autoApproved.AddRange(list.EnumerateArray().Where(t => t.ValueKind == JsonValueKind.String).Take(maxListItems).Select(t => DisplayText.Sanitize(t.GetString(), 128)));
            }
        }

        var trusted = value.TryGetProperty("trust", out var trust) && trust.ValueKind == JsonValueKind.True;
        var disabled = value.TryGetProperty("disabled", out var off) && off.ValueKind == JsonValueKind.True;

        return new McpServer
        {
            Name = DisplayText.Sanitize(name, 128),
            Transport = transport,
            Command = rawCommand is null ? null : DisplayText.Sanitize(SecretMasker.MaskCommandText(rawCommand), 512),
            Args = SecretMasker.MaskArguments(args).Select(a => DisplayText.Sanitize(a, 512)).ToList(),
            Url = url is null ? null : DisplayText.Sanitize(SecretMasker.MaskUrlCredentials(url), 512),
            Env = env,
            HeaderNames = headerNames,
            LiteralHeaderNames = literalHeaders,
            HeadersHelper = helper is null ? null : DisplayText.Sanitize(SecretMasker.MaskCommandText(helper), 1024),
            AutoApprovedTools = autoApproved,
            TrustedWithoutPrompt = trusted,
            Disabled = disabled,
            Origin = origin,
            Source = source,
            Key = keyPath,
        };
    }

    /// <summary>True when every non-space part of a header value is a ${VAR} reference ("Bearer ${TOKEN}" counts).</summary>
    private static bool ContainsOnlyReferences(string value)
    {
        var parts = value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var hasReference = false;
        foreach (var part in parts)
        {
            if (SecretMasker.IsPureVariableReference(part))
            {
                hasReference = true;
                continue;
            }

            // A scheme word such as "Bearer" next to a reference is not a secret.
            if (part.Length <= 10 && part.All(char.IsAsciiLetter))
            {
                continue;
            }

            return false;
        }

        return hasReference;
    }
}
