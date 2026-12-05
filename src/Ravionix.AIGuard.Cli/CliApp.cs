using Ravionix.AIGuard.Core;
using Ravionix.AIGuard.Core.Agents;
using Ravionix.AIGuard.Core.IO;
using Ravionix.AIGuard.Core.Policy;
using Ravionix.AIGuard.Core.Reporting;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Native;

namespace Ravionix.AIGuard.Cli;

/// <summary>
/// The command-line host, separated from Main so tests can drive it with fake writers and scanners.
/// <para>
/// Crash path (promise 2): if anything throws, only the exception's type is printed. Exception
/// messages are never shown or written anywhere, because a message can quote file content.
/// </para>
/// </summary>
public static class CliApp
{
    public static int Run(string[] args, TextWriter output, TextWriter error, Func<Stream> rawOutput, Func<MachineScanRequest, MachineScanResult> scan, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(rawOutput);
        ArgumentNullException.ThrowIfNull(scan);

        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            output.WriteLine($"{Product.DisplayName} - local-only scanner for AI agent permissions.");
            output.WriteLine();
            output.WriteLine("  aiguard scan [--project <folder>]... [--known-projects] [--json | --html]");
            output.WriteLine();
            output.WriteLine("  --project <folder>  Also scan this project's agent config folders (.claude, .cursor, .vscode, ...) and .env files. Repeatable.");
            output.WriteLine("  --known-projects    Also scan project folders Claude Code has recorded.");
            output.WriteLine("  --json              Print the result as JSON.");
            output.WriteLine("  --html              Print a self-contained HTML report. Redirect it to save it, e.g. > report.html");
            return args.Length == 0 ? 1 : 0;
        }

        if (args[0] != "scan")
        {
            error.WriteLine("Unknown command. Run 'aiguard --help'.");
            return 2;
        }

        var projects = new List<string>();
        var json = false;
        var html = false;
        var knownProjects = false;

        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--project" when i + 1 < args.Length:
                    projects.Add(args[++i]);
                    break;
                case "--known-projects":
                    knownProjects = true;
                    break;
                case "--json":
                    json = true;
                    break;
                case "--html":
                    html = true;
                    break;
                default:
                    error.WriteLine("Unknown option. Run 'aiguard --help'.");
                    return 2;
            }
        }

        try
        {
            var result = scan(new MachineScanRequest { ProjectRoots = projects, IncludeKnownProjects = knownProjects });

            if (json && html)
            {
                error.WriteLine("Choose one of --json or --html.");
                return 2;
            }

            if (html)
            {
                HtmlReportWriter.Write(output, result, (time ?? TimeProvider.System).GetUtcNow());
            }
            else if (json)
            {
                using var stream = rawOutput();
                ScanReportWriter.WriteJson(stream, result);
                output.WriteLine();
            }
            else
            {
                ScanReportWriter.WriteText(output, result);
            }

            return 0;
        }
#pragma warning disable CA1031 // The last line of defence for promise 2: nothing from an exception may reach the console.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            error.WriteLine($"The scan stopped unexpectedly ({ex.GetType().Name}). Details are not shown because they could include file contents.");
            return 3;
        }
    }

    /// <summary>The real scanner: this user's folders, the real registry and process list, the persisted fingerprint salt.</summary>
    public static MachineScanResult ScanThisPc(MachineScanRequest request)
    {
        // F23: the command-line tool's own folder is never reported as a fake copy of AI Guard.
        return ThisPc.Scan(ScanEnvironment.FromCurrentUser(), request with { OwnCopy = new(AppContext.BaseDirectory, null, false, []) }, CancellationToken.None);
    }
}
