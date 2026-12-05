using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using Ravionix.AIGuard.Core.Watch;

namespace Ravionix.AIGuard.Hook;

/// <summary>
/// F27: aiguard-hook.exe. Claude Code runs it on each prompt and tool use (Live mode watch). It looks for AI Guard's
/// pipe first, without waiting: when AI Guard isn't running, it exits at once without reading anything. Otherwise it
/// reads the allowed facts from stdin and sends them. F27c: for a PreToolUse it waits briefly for AI Guard's one-byte
/// answer; on "ask" it prints its own fixed <see cref="LiveModeProtocol.AskJson"/>, and otherwise nothing. Nothing the
/// app sends is ever printed, and nothing goes to stderr. It always exits 0, so Claude Code carries on whatever happens
/// here (fail open).
/// </summary>
internal static class Program
{
    /// <summary>How long sending the message and, for a PreToolUse, waiting for AI Guard's answer may take in all.</summary>
    internal static readonly TimeSpan AnswerLimit = TimeSpan.FromMilliseconds(400);

    private static async Task<int> Main()
    {
        try
        {
            if (WindowsIdentity.GetCurrent().User?.Value is { } sid)
            {
                await RunAsync(Console.OpenStandardInput(), Console.OpenStandardOutput(), Environment.GetEnvironmentVariable("USERPROFILE"), LiveModeProtocol.PipeName(sid)).ConfigureAwait(false);
            }
        }
#pragma warning disable CA1031 // Fail open: nothing may reach Claude Code from here, whatever went wrong.
        catch (Exception)
#pragma warning restore CA1031
        {
        }

        return 0;
    }

    internal static async Task RunAsync(Stream stdin, Stream stdout, string? profile, string pipeName)
    {
        // CurrentUserOnly: only a pipe owned by this user is accepted, so another account can't pose as AI Guard.
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous);
        try
        {
            pipe.Connect(0);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            return; // AI Guard isn't running (or isn't listening): nothing to do, no waiting.
        }

        if (HookInput.Read(stdin) is not { } fields)
        {
            return;
        }

        var message = new LiveModeMessage(
            fields["hook_event_name"],
            fields.GetValueOrDefault("permission_mode"),
            fields.TryGetValue("session_id", out var session) ? LiveModeProtocol.HashSession(session) : null,
            fields.TryGetValue("cwd", out var cwd) ? LiveModeProtocol.FoldProfile(cwd, profile) : null,
            fields.GetValueOrDefault("tool_name"));
        // One time limit for sending and for the answer: an app that doesn't read (stuck, or a program posing as AI
        // Guard) can't hold Claude Code up for longer than this.
        using var limit = new CancellationTokenSource(AnswerLimit);
        await pipe.WriteAsync(LiveModeProtocol.Frame(LiveModeProtocol.Write(message)), limit.Token).ConfigureAwait(false);
        await pipe.FlushAsync(limit.Token).ConfigureAwait(false);
        if (message.Event != "PreToolUse")
        {
            return;
        }

        var answer = new byte[1];
        if (await pipe.ReadAsync(answer, limit.Token).ConfigureAwait(false) == 1 && answer[0] == LiveModeProtocol.AskByte)
        {
            var ask = Encoding.UTF8.GetBytes(LiveModeProtocol.AskJson);
            await stdout.WriteAsync(ask).ConfigureAwait(false);
            await stdout.FlushAsync().ConfigureAwait(false);
        }
    }
}
