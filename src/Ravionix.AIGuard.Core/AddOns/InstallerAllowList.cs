using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ravionix.AIGuard.Core.ClaudeCode;

namespace Ravionix.AIGuard.Core.AddOns;

/// <summary>One vetted installer: the exact URL, the shells it is documented to be piped to, and where the vendor says so.</summary>
public sealed record KnownInstaller(string Url, IReadOnlyList<string> Shells, string Vendor, string Source);

/// <summary>
/// The well-known installer allow-list (P1; Advisor policy, design note section 21). A download piped
/// to a shell is High, unless the command is exactly one of these vendor-documented installers: the
/// whole literal https URL from the list, fetched with curl, wget or Invoke-RestMethod using plain flags,
/// piped straight to the shell the vendor documents, with nothing else in the pipeline. Such a line is
/// reported as Medium ("runs a well-known installer from the internet; fine if you expect it").
/// <para>
/// Entries are exact canonical URLs (no wildcards, query, fragment, user info or port). If the data file
/// is missing, malformed or has any invalid entry, the list is empty and everything stays High.
/// </para>
/// </summary>
public sealed partial class InstallerAllowList
{
    private const string ResourceName = "Ravionix.AIGuard.Core.AddOns.installer-allowlist.json";

    /// <summary>A vendor installer command is short; anything longer is not one.</summary>
    private const int MaxCommandLength = 2_048;
    private static readonly HashSet<string> AllowedShells = new(StringComparer.Ordinal) { "sh", "bash", "zsh", "iex" };
    private static readonly Lazy<InstallerAllowList> EmbeddedList = new(() => TryLoad(Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName)));

    private readonly Dictionary<string, KnownInstaller> _byUrl;

    private InstallerAllowList(string version, IReadOnlyList<KnownInstaller> installers, bool loadFailed)
    {
        Version = version;
        Installers = installers;
        LoadFailed = loadFailed;
        _byUrl = installers.ToDictionary(i => i.Url, StringComparer.Ordinal);
    }

    public static InstallerAllowList Embedded => EmbeddedList.Value;

    public string Version { get; }

    /// <summary>True when the data could not be used; then nothing is treated as a well-known installer.</summary>
    public bool LoadFailed { get; }

    public IReadOnlyList<KnownInstaller> Installers { get; }

    /// <summary>Loads and validates the list. Never throws: any problem gives an empty list with <see cref="LoadFailed"/> set.</summary>
    public static InstallerAllowList TryLoad(Stream? json)
    {
        if (json is null)
        {
            return Failed();
        }

        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
            var root = document.RootElement;
            if (root.GetProperty("id").GetString() != "ravionix-installer-allowlist")
            {
                return Failed();
            }

            var version = root.GetProperty("version").GetString() ?? string.Empty;
            var installers = new List<KnownInstaller>();
            foreach (var entry in root.GetProperty("installers").EnumerateArray().Take(100))
            {
                var installer = new KnownInstaller(
                    entry.GetProperty("url").GetString() ?? string.Empty,
                    entry.GetProperty("shells").EnumerateArray().Select(s => s.GetString() ?? string.Empty).ToList(),
                    entry.GetProperty("vendor").GetString() ?? string.Empty,
                    entry.GetProperty("source").GetString() ?? string.Empty);
                if (!Valid(installer))
                {
                    return Failed();
                }

                installers.Add(installer);
            }

            return installers.Count == 0 || installers.Select(i => i.Url).Distinct(StringComparer.Ordinal).Count() != installers.Count
                ? Failed()
                : new InstallerAllowList(version, installers, loadFailed: false);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or ArgumentException)
        {
            return Failed();
        }
    }

    /// <summary>True when the line runs only vetted installers, exactly as allowed, and no other download-and-run.</summary>
    public bool IsWellKnownInstaller(string line) => TryMatch(line, out _, out _);

    /// <summary>As <see cref="IsWellKnownInstaller"/>, also giving the matched command and its entry.</summary>
    public bool TryMatch(string line, out string command, out KnownInstaller? installer)
    {
        command = string.Empty;
        installer = null;
        if (_byUrl.Count == 0 || string.IsNullOrEmpty(line))
        {
            return false;
        }

        var masked = line.ToCharArray();
        var allowed = 0;
        foreach (Match start in Fetcher().Matches(line).Take(50))
        {
            var (from, to) = Extent(line, start.Index);
            if (to - from > MaxCommandLength)
            {
                continue;
            }

            var candidate = line[from..to];
            var strict = Strict().Match(candidate);
            if (!strict.Success)
            {
                continue;
            }

            var shell = strict.Groups["shell"].Value.Equals("invoke-expression", StringComparison.OrdinalIgnoreCase) ? "iex" : strict.Groups["shell"].Value.ToLowerInvariant();
            var isPowerShell = strict.Groups["ps"].Success;
            if (!_byUrl.TryGetValue(strict.Groups["url"].Value, out var entry) || !entry.Shells.Contains(shell, StringComparer.Ordinal) || isPowerShell != (shell == "iex"))
            {
                continue;
            }

            Array.Fill(masked, ' ', from, to - from);
            allowed++;
            command = candidate;
            installer = entry;
        }

        return allowed > 0 && !CommandPatterns.Analyze(new string(masked)).DownloadAndRun;
    }

    /// <summary>
    /// Where the command starting at <paramref name="start"/> ends: at the matching quote when it sits
    /// inside a quoted string (as in code: args:["-c","curl ... | sh"]), else at the end of the line.
    /// </summary>
    private static (int From, int To) Extent(string line, int start)
    {
        if (start > 0 && line[start - 1] is '"' or '\'' or '`')
        {
            var close = line.IndexOf(line[start - 1], start);
            return (start, close < 0 ? line.Length : close);
        }

        return (start, line.Length);
    }

    private static bool Valid(KnownInstaller installer)
    {
        if (!Uri.TryCreate(installer.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort
            || uri.Query.Length > 0 || uri.Fragment.Length > 0 || uri.UserInfo.Length > 0 || installer.Url.Contains('*', StringComparison.Ordinal)
            || !string.Equals(uri.GetLeftPart(UriPartial.Path), installer.Url, StringComparison.Ordinal)
            || !string.Equals(uri.Host, uri.Host.ToLowerInvariant(), StringComparison.Ordinal))
        {
            return false;
        }

        return installer.Shells.Count > 0 && installer.Shells.All(AllowedShells.Contains) && installer.Vendor.Length > 0
            && Uri.TryCreate(installer.Source, UriKind.Absolute, out var source) && source.Scheme == Uri.UriSchemeHttps;
    }

    private static InstallerAllowList Failed() => new(string.Empty, [], loadFailed: true);

    [GeneratedRegex(@"\b(curl|wget|irm|iwr|invoke-restmethod|invoke-webrequest)\b", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Fetcher();

    /// <summary>
    /// The whole command, anchored: a fetcher with plain dash flags only, one URL with no quotes,
    /// variables or separators, piped straight into the shell, then at most plain dash arguments.
    /// </summary>
    [GeneratedRegex(@"^(?:(?<posix>curl|wget)(?:\s+-{1,2}[A-Za-z0-9][A-Za-z0-9-]*)*\s+(?<url>https://[A-Za-z0-9.\-/_~%:@]+)\s*\|\s*(?<shell>sh|bash|zsh)(?:\s+-{1,2}[A-Za-z0-9-]*)*|(?<ps>irm|iwr|invoke-restmethod|invoke-webrequest)(?:\s+-[A-Za-z]+)*\s+(?<url>https://[A-Za-z0-9.\-/_~%:@]+)\s*\|\s*(?<shell>iex|invoke-expression))\s*$", RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Strict();
}
