using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using Ravionix.AIGuard.Core.Watch;

namespace Ravionix.AIGuard.Desktop.Watch;

/// <summary>
/// F27 (Advisor, owner-approved 2026-10-29; design note section 51): the app's end of Live mode watch. A named pipe for
/// this Windows user only (the SID in the name; PipeOptions.CurrentUserOnly sets its access to this user alone), served
/// off the window's thread. One framed message per connection (two bytes of length, then at most
/// <see cref="LiveModeProtocol.MaxMessageBytes"/>), read within a short time limit; a malformed, oversized or slow
/// message is dropped silently. F27c: a PreToolUse gets a one-byte answer, <see cref="LiveModeProtocol.AskByte"/> or 0,
/// from <c>received</c>. The pipe is opened as the first instance of its name, so if another program already holds the
/// name, it doesn't start and says so. Messages are untrusted: they can at most raise an alert or get "ask".
/// </summary>
/// <param name="received">Called on the pipe's thread with each message; true answers a PreToolUse with "ask".</param>
public sealed class LiveModeServer(Func<LiveModeMessage, bool> received) : IDisposable
{
    /// <summary>Listeners at once, so a burst of hook calls (several sessions) is not turned away.</summary>
    private const int Listeners = 2;

    private static readonly TimeSpan ReadLimit = TimeSpan.FromMilliseconds(300);

    private readonly CancellationTokenSource _stop = new();

    /// <summary>The pipe name for this Windows user.</summary>
    public static string Name => LiveModeProtocol.PipeName(WindowsIdentity.GetCurrent().User?.Value ?? "unknown");

    /// <summary>Starts listening; false, with the reason in words, when the pipe can't be opened (name taken, no access).</summary>
    public bool Start(out string? problem) => Start(Name, out problem);

    /// <summary>The same with a given pipe name (tests use their own, so they never meet a running AI Guard).</summary>
    public bool Start(string name, out string? problem)
    {
        NamedPipeServerStream first;
        try
        {
            first = Create(name, PipeOptions.FirstPipeInstance);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problem = "Live mode watch can't start: another program is already using its connection on this PC.";
            return false;
        }

        problem = null;
        _ = Task.Run(() => ListenAsync(name, first, _stop.Token));
        for (var i = 1; i < Listeners; i++)
        {
            _ = Task.Run(() => ListenAsync(name, null, _stop.Token));
        }

        return true;
    }

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
    }

    private static NamedPipeServerStream Create(string name, PipeOptions extra) =>
        new(name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous | extra);

    private async Task ListenAsync(string name, NamedPipeServerStream? first, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                pipe = first ?? Create(name, PipeOptions.None);
                first = null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return;
            }

            await using (pipe.ConfigureAwait(false))
            {
                try
                {
                    await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
                    if (await ReadAsync(pipe, stop).ConfigureAwait(false) is { } message)
                    {
                        var ask = received(message);
                        if (message.Event == "PreToolUse")
                        {
                            await pipe.WriteAsync(new[] { ask ? LiveModeProtocol.AskByte : (byte)0 }, stop).ConfigureAwait(false);
                            await pipe.FlushAsync(stop).ConfigureAwait(false);
                        }
                    }
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
                {
                    // A client that went away, wrote too slowly or too much: dropped, and the next one is served.
                }
            }
        }
    }

    /// <summary>One framed message within <see cref="ReadLimit"/>; a length over the cap, or a short read, gives null.</summary>
    internal static async Task<LiveModeMessage?> ReadAsync(Stream pipe, CancellationToken stop)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(ReadLimit);
        var header = new byte[2];
        if (!await FillAsync(pipe, header, limit.Token).ConfigureAwait(false))
        {
            return null;
        }

        var length = header[0] | (header[1] << 8);
        if (length is 0 or > LiveModeProtocol.MaxMessageBytes)
        {
            return null;
        }

        var body = new byte[length];
        return await FillAsync(pipe, body, limit.Token).ConfigureAwait(false) ? LiveModeProtocol.Read(body) : null;
    }

    private static async Task<bool> FillAsync(Stream pipe, byte[] buffer, CancellationToken token)
    {
        var filled = 0;
        while (filled < buffer.Length)
        {
            var n = await pipe.ReadAsync(buffer.AsMemory(filled), token).ConfigureAwait(false);
            if (n == 0)
            {
                return false;
            }

            filled += n;
        }

        return true;
    }
}
