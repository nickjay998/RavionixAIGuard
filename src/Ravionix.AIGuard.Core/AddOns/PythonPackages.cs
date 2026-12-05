using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.ClaudeCode;
using Ravionix.AIGuard.Core.IO;

namespace Ravionix.AIGuard.Core.AddOns;

/// <summary>
/// Finds the code of a Python MCP server on disk, offline: nothing is launched, no interpreter is
/// asked. Sources:
/// <list type="bullet">
/// <item>uv tool environments: UV_TOOL_DIR or %APPDATA%\uv\data\tools\&lt;package&gt;\Lib\site-packages
/// (https://docs.astral.sh/uv/reference/storage/; the Windows default under the data directory is inferred).</item>
/// <item>uvx environments in the uv cache: UV_CACHE_DIR or %LOCALAPPDATA%\uv\cache. The cache layout is not
/// documented, so its archive-v0 and environments-v2 entries are searched for the package's .dist-info
/// folder, bounded (inferred).</item>
/// <item>pip: site-packages beside an absolute interpreter path in the config ("-m module"), or beside a
/// venv console script (Scripts\name.exe).</item>
/// </list>
/// Returns module folders, or single-module .py files.
/// </summary>
internal static class PythonPackages
{
    private const int MaxCacheEntries = 2_000;

    public static IEnumerable<string> Locate(McpServer server, AgentScanContext context)
    {
        var env = context.Environment;
        var reader = context.Reader;
        var command = server.Command ?? string.Empty;
        var name = Path.GetFileNameWithoutExtension(command).ToLowerInvariant();
        var args = server.Args;
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var uvArgs = name switch
        {
            "uvx" => args,
            "uv" when args.Count >= 2 && args[0] == "tool" && args[1] == "run" => args.Skip(2).ToList(),
            _ => null,
        };

        if (uvArgs is not null && UvPackage(uvArgs) is { } package)
        {
            var normalized = Normalize(package);
            var toolDir = string.IsNullOrWhiteSpace(env.UvToolDirOverride) ? Path.Combine(env.AppData, "uv", "data", "tools") : env.UvToolDirOverride;
            foreach (var tool in new[] { package, normalized, package.ToLowerInvariant() }.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                Add(Modules(reader, Path.Combine(toolDir, tool, "Lib", "site-packages"), normalized));
            }

            var cache = string.IsNullOrWhiteSpace(env.UvCacheDirOverride) ? Path.Combine(env.LocalAppData, "uv", "cache") : env.UvCacheDirOverride;
            var lister = new SafeDirectoryLister(reader);
            var roots = lister.Walk(Path.Combine(cache, "archive-v0"), maxDepth: 0).Entries.Where(e => e.IsDirectory).Take(MaxCacheEntries).Select(e => e.FullPath)
                .Concat(lister.Walk(Path.Combine(cache, "environments-v2"), maxDepth: 0).Entries.Where(e => e.IsDirectory).Take(MaxCacheEntries)
                    .Select(e => Path.Combine(e.FullPath, "Lib", "site-packages")));
            foreach (var root in roots)
            {
                if (found.Count > 0)
                {
                    break;
                }

                Add(Modules(reader, root, normalized));
            }
        }
        else if (Path.IsPathFullyQualified(command) && !command.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var folder = Path.GetDirectoryName(command)!;
            var sitePackages = new[] { Path.Combine(folder, "Lib", "site-packages"), Path.Combine(Path.GetDirectoryName(folder) ?? folder, "Lib", "site-packages") };
            string? module = null;

            if (name is "python" or "pythonw" or "python3")
            {
                var at = args.ToList().IndexOf("-m");
                module = at >= 0 && at + 1 < args.Count ? args[at + 1] : null;
            }
            else if (Path.GetFileName(folder).Equals("Scripts", StringComparison.OrdinalIgnoreCase))
            {
                module = name;
            }

            if (module is not null)
            {
                foreach (var root in sitePackages)
                {
                    Add(Modules(reader, root, Normalize(module)));
                }
            }
        }

        return found;

        void Add(IEnumerable<string> paths)
        {
            foreach (var path in paths)
            {
                found.Add(path);
            }
        }
    }

    /// <summary>"--from pkg==1.0 cmd" gives pkg; otherwise the first argument that is not a flag. Version, extras and markers are cut.</summary>
    internal static string? UvPackage(IReadOnlyList<string> args)
    {
        var from = args.ToList().IndexOf("--from");
        var spec = from >= 0 && from + 1 < args.Count ? args[from + 1] : args.FirstOrDefault(a => !a.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(spec))
        {
            return null;
        }

        var end = spec.IndexOfAny(['=', '<', '>', '!', '~', '@', '[', ';', ' ']);
        var package = (end > 0 ? spec[..end] : spec).Trim();
        return package.Length == 0 || package.Contains("..", StringComparison.Ordinal) || package.IndexOfAny(['\\', '/', ':']) >= 0 ? null : package;
    }

    /// <summary>PEP 503-style: lower case, runs of "-", "_" and "." become "_" (the importable form).</summary>
    internal static string Normalize(string name) =>
        string.Join('_', name.ToLowerInvariant().Split(['-', '_', '.'], StringSplitOptions.RemoveEmptyEntries));

    /// <summary>The package's modules in one site-packages folder, found through its .dist-info folder.</summary>
    private static IEnumerable<string> Modules(SafeFileReader reader, string sitePackages, string normalized)
    {
        var listing = new SafeDirectoryLister(reader).Walk(sitePackages, maxDepth: 0);
        var distInfo = listing.Entries.FirstOrDefault(e => e.IsDirectory
            && e.Name.EndsWith(".dist-info", StringComparison.OrdinalIgnoreCase)
            && Normalize(e.Name.Split('-')[0]) == normalized);
        if (distInfo is null)
        {
            yield break;
        }

        var names = new List<string> { normalized };
        var topLevel = reader.ReadAll(Path.Combine(distInfo.FullPath, "top_level.txt"), 16 * 1024);
        if (topLevel.IsOk)
        {
            names.AddRange(System.Text.Encoding.UTF8.GetString(topLevel.Content.Span).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(10));
        }

        foreach (var module in names.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (module.IndexOfAny(['\\', '/', ':']) >= 0 || module.Contains("..", StringComparison.Ordinal))
            {
                continue;
            }

            var folder = listing.Entries.FirstOrDefault(e => e.IsDirectory && e.Name.Equals(module, StringComparison.OrdinalIgnoreCase));
            if (folder is not null)
            {
                yield return folder.FullPath;
                continue;
            }

            var file = listing.Entries.FirstOrDefault(e => !e.IsDirectory && e.Name.Equals(module + ".py", StringComparison.OrdinalIgnoreCase));
            if (file is not null)
            {
                yield return file.FullPath;
            }
        }
    }
}
