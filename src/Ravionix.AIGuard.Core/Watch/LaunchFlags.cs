using Ravionix.AIGuard.Core.Findings;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Core.Watch;

/// <summary>
/// F10: how an agent was started, from its command line. Two steps, so that nothing but flag names ever leaves the
/// buffer the command line was read into:
/// <list type="number">
/// <item><see cref="AgentOf"/> decides from the program and the raw text whether the process is an agent at all.
/// When it is not, the caller zeroes and drops the buffer without looking further.</item>
/// <item><see cref="Flags"/> picks out the known flags and documented values, as this class's own constants, and
/// <see cref="Read"/> turns them into a level. Every other word is ignored and never copied.</item>
/// </list>
/// Each flag is cited from the vendor's docs, checked 2026-10-20 (design note section 32):
/// <list type="bullet">
/// <item>Claude Code: <c>--dangerously-skip-permissions</c>, <c>--permission-mode</c>,
/// <c>--allow-dangerously-skip-permissions</c> (https://code.claude.com/docs/en/cli-reference).</item>
/// <item>Codex: <c>--dangerously-bypass-approvals-and-sandbox</c> / <c>--yolo</c>, <c>--sandbox</c> / <c>-s</c>,
/// <c>--ask-for-approval</c> / <c>-a</c> (https://learn.chatgpt.com/docs/developer-commands?surface=cli).</item>
/// <item>Gemini CLI: <c>--yolo</c> / <c>-y</c> (deprecated, still accepted), <c>--approval-mode</c>
/// (https://geminicli.com/docs/cli/cli-reference).</item>
/// <item>Copilot CLI: <c>--allow-all-tools</c>, <c>--allow-all-paths</c>, <c>--allow-all</c> / <c>--yolo</c>
/// (https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/allowing-tools).</item>
/// </list>
/// </summary>
public static class LaunchFlags
{
    /// <summary>The npm packages the four command-line agents run from, when node.exe starts them.</summary>
    private static readonly (string Package, AgentKind Agent)[] Packages =
    [
        ("@anthropic-ai/claude-code", AgentKind.ClaudeCode),
        ("@openai/codex", AgentKind.Codex),
        ("@google/gemini-cli", AgentKind.GeminiCli),
        ("@github/copilot", AgentKind.CopilotCli),
    ];

    private static readonly string[] CopilotAll = ["--allow-all", "--yolo", "--allow-all-tools"];

    /// <summary>Programs that are the agent itself.</summary>
    private static readonly Dictionary<string, AgentKind> Programs = new(StringComparer.OrdinalIgnoreCase)
    {
        ["claude.exe"] = AgentKind.ClaudeCode,
        ["codex.exe"] = AgentKind.Codex,
        ["copilot.exe"] = AgentKind.CopilotCli,
    };

    /// <summary>Parents that start node.exe for a person typing a command: shells, terminal hosts and editors.</summary>
    public static IReadOnlySet<string> ShellParents { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "wsl.exe", "OpenConsole.exe", "conhost.exe", "WindowsTerminal.exe",
        "Code.exe", "Cursor.exe", "Windsurf.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe",
    };

    /// <summary>Whether a new process is worth reading the command line of: an agent's own program, or node.exe started by a shell.</summary>
    public static bool Worth(string image, string? parentImage) =>
        Programs.ContainsKey(image) || (string.Equals(image, "node.exe", StringComparison.OrdinalIgnoreCase) && parentImage is not null && ShellParents.Contains(parentImage));

    /// <summary>
    /// The agent a process is, from its program and, for node.exe, the package path in its raw command line. Null for
    /// anything else, and then the caller drops the text unread.
    /// </summary>
    public static AgentKind? AgentOf(string image, ReadOnlySpan<char> commandLine)
    {
        if (Programs.TryGetValue(image, out var agent))
        {
            return agent;
        }

        if (!string.Equals(image, "node.exe", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        foreach (var (package, kind) in Packages)
        {
            if (commandLine.Contains(package, StringComparison.OrdinalIgnoreCase) || commandLine.Contains(package.Replace('/', '\\'), StringComparison.OrdinalIgnoreCase))
            {
                return kind;
            }
        }

        return null;
    }

    /// <summary>
    /// The launch flags that change how much the agent may do, by name, and the level they give. Words are the command
    /// line's words; only the flags below are looked at, and a value is kept only when it is a documented one.
    /// </summary>
    public static LaunchMode Read(AgentKind agent, IEnumerable<string> words)
    {
        ArgumentNullException.ThrowIfNull(words);
        var list = words.ToList();
        var found = new List<string>();
        var level = AgentLevel.AsksFirst;

        string? Value(string flag, params string[] allowed)
        {
            for (var i = 0; i < list.Count; i++)
            {
                var word = list[i];
                string? value = null;
                if (string.Equals(word, flag, StringComparison.Ordinal) && i + 1 < list.Count)
                {
                    value = list[i + 1];
                }
                else if (word.StartsWith(flag + "=", StringComparison.Ordinal))
                {
                    value = word[(flag.Length + 1)..];
                }

                if (value is not null && allowed.Contains(value, StringComparer.Ordinal))
                {
                    return value;
                }
            }

            return null;
        }

        bool Has(string flag) => list.Contains(flag, StringComparer.Ordinal);

        void Raise(AgentLevel to, string name)
        {
            found.Add(name);
            level = (AgentLevel)Math.Max((int)level, (int)to);
        }

        switch (agent)
        {
            case AgentKind.ClaudeCode:
                if (Has("--dangerously-skip-permissions"))
                {
                    Raise(AgentLevel.FullControl, "--dangerously-skip-permissions");
                }

                switch (Value("--permission-mode", "bypassPermissions", "auto", "acceptEdits", "dontAsk", "plan", "default", "manual"))
                {
                    case "bypassPermissions": Raise(AgentLevel.FullControl, "--permission-mode bypassPermissions"); break;
                    case "auto": Raise(AgentLevel.ALotOfFreedom, "--permission-mode auto"); break;
                    case "acceptEdits": Raise(AgentLevel.SomeFreedom, "--permission-mode acceptEdits"); break;
                }

                if (Has("--allow-dangerously-skip-permissions"))
                {
                    Raise(AgentLevel.ALotOfFreedom, "--allow-dangerously-skip-permissions");
                }

                break;

            case AgentKind.Codex:
                if (Has("--dangerously-bypass-approvals-and-sandbox") || Has("--yolo"))
                {
                    Raise(AgentLevel.FullControl, Has("--yolo") ? "--yolo" : "--dangerously-bypass-approvals-and-sandbox");
                }

                var sandbox = Value("--sandbox", "read-only", "workspace-write", "danger-full-access") ?? Value("-s", "read-only", "workspace-write", "danger-full-access");
                var never = (Value("--ask-for-approval", "on-request", "never") ?? Value("-a", "on-request", "never")) == "never";
                if (sandbox == "danger-full-access")
                {
                    Raise(never ? AgentLevel.FullControl : AgentLevel.ALotOfFreedom, "--sandbox danger-full-access" + (never ? " --ask-for-approval never" : string.Empty));
                }
                else if (never)
                {
                    Raise(AgentLevel.ALotOfFreedom, "--ask-for-approval never");
                }

                break;

            case AgentKind.GeminiCli:
                if (Has("--yolo") || Has("-y"))
                {
                    Raise(AgentLevel.FullControl, Has("--yolo") ? "--yolo" : "-y");
                }

                switch (Value("--approval-mode", "default", "auto_edit", "yolo", "plan"))
                {
                    case "yolo": Raise(AgentLevel.FullControl, "--approval-mode yolo"); break;
                    case "auto_edit": Raise(AgentLevel.SomeFreedom, "--approval-mode auto_edit"); break;
                }

                break;

            case AgentKind.CopilotCli:
                foreach (var flag in CopilotAll.Where(Has))
                {
                    Raise(AgentLevel.FullControl, flag);
                }

                if (Has("--allow-all-paths"))
                {
                    Raise(AgentLevel.ALotOfFreedom, "--allow-all-paths");
                }

                break;
        }

        return new LaunchMode(agent, level, found);
    }

    /// <summary>Every flag <see cref="Read"/> looks at, for any agent.</summary>
    private static readonly string[] KnownFlags =
    [
        "--dangerously-skip-permissions", "--permission-mode", "--allow-dangerously-skip-permissions",
        "--dangerously-bypass-approvals-and-sandbox", "--yolo", "--sandbox", "-s", "--ask-for-approval", "-a",
        "-y", "--approval-mode", "--allow-all-tools", "--allow-all-paths", "--allow-all",
    ];

    /// <summary>The flags that take a value.</summary>
    private static readonly string[] ValueFlags = ["--permission-mode", "--sandbox", "-s", "--ask-for-approval", "-a", "--approval-mode"];

    /// <summary>Every documented value of those flags.</summary>
    private static readonly string[] KnownValues =
    [
        "bypassPermissions", "auto", "acceptEdits", "dontAsk", "plan", "default", "manual",
        "read-only", "workspace-write", "danger-full-access", "on-request", "never", "auto_edit", "yolo",
    ];

    /// <summary>
    /// The flags in a command line, as this class's own constants. A word is compared with the known flags and values
    /// where it lies in the buffer; nothing from the buffer is ever copied into a string, so the buffer can be zeroed
    /// and nothing of it is left behind (the reviewer's condition for reading command lines, F10). Words are split on
    /// spaces outside double quotes, and quotes around a word are ignored.
    /// </summary>
    public static IReadOnlyList<string> Flags(ReadOnlySpan<char> commandLine)
    {
        var found = new List<string>();
        string? expecting = null;
        var i = 0;
        while (i < commandLine.Length)
        {
            while (i < commandLine.Length && char.IsWhiteSpace(commandLine[i]))
            {
                i++;
            }

            var start = i;
            var quoted = false;
            while (i < commandLine.Length && (quoted || !char.IsWhiteSpace(commandLine[i])))
            {
                quoted ^= commandLine[i] == '"';
                i++;
            }

            var word = commandLine[start..i].Trim('"');
            if (word.IsEmpty)
            {
                continue;
            }

            if (expecting is not null && Known(KnownValues, word) is { } value)
            {
                found.Add(value);
                expecting = null;
                continue;
            }

            expecting = null;
            var equals = word.IndexOf('=');
            if (equals > 0 && Known(ValueFlags, word[..equals]) is { } named)
            {
                if (Known(KnownValues, word[(equals + 1)..]) is { } given)
                {
                    found.Add(named);
                    found.Add(given);
                }

                continue;
            }

            if (Known(KnownFlags, word) is { } flag)
            {
                found.Add(flag);
                expecting = ValueFlags.Contains(flag, StringComparer.Ordinal) ? flag : null;
            }
        }

        return found;
    }

    /// <summary>The constant equal to <paramref name="word"/>, or null.</summary>
    private static string? Known(string[] constants, ReadOnlySpan<char> word)
    {
        foreach (var constant in constants)
        {
            if (word.SequenceEqual(constant))
            {
                return constant;
            }
        }

        return null;
    }
}

/// <summary>How an agent was started: the level its launch flags give and the flags, by name only.</summary>
public sealed record LaunchMode(AgentKind Agent, AgentLevel Level, IReadOnlyList<string> Flags)
{
    public bool FullControl => Level == AgentLevel.FullControl;
}
