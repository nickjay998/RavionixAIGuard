using Ravionix.AIGuard.Cli;

// Command-line host. The product name shown to users comes from Product.DisplayName.
//
//   aiguard scan [--project <folder>]... [--known-projects] [--json]
//
// Reads configuration only. Never starts a process, never touches the network, never writes to the
// files it inspects. Output goes to the console; nothing is saved unless the user redirects it. The
// only file it writes is its own fingerprint salt under %LOCALAPPDATA%\RavionixAIGuard.
return CliApp.Run(args, Console.Out, Console.Error, Console.OpenStandardOutput, CliApp.ScanThisPc);

/// <summary>Entry point. Public so architecture tests can load this assembly by type.</summary>
public partial class Program;
