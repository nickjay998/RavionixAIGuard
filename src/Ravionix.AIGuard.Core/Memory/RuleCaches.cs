namespace Ravionix.AIGuard.Core.Memory;

/// <summary>
/// A value made on first use that can be let go and made again on next use. Thread safe: a caller gets either the old
/// or the new value, both complete.
/// </summary>
public sealed class ResettableLazy<T>(Func<T> factory)
    where T : class
{
    private Lazy<T> _lazy = new(factory, LazyThreadSafetyMode.ExecutionAndPublication);

    public T Value => Volatile.Read(ref _lazy).Value;

    public void Reset() => Volatile.Write(ref _lazy, new Lazy<T>(factory, LazyThreadSafetyMode.ExecutionAndPublication));
}

/// <summary>
/// F10.1: the secret and add-on rule packs use NonBacktracking regexes, whose matchers keep a cache that grows with
/// the text they have read. After a full scan that is a few hundred MB, held for as long as the packs live. While
/// AI Guard only watches from the notification area it lets them go; the next use loads the packs again, and Watch's
/// small settings checks grow only a small cache.
/// </summary>
public static class RuleCaches
{
    private static readonly List<Action> Resets = [];

    /// <summary>Lets go of every rule pack and the matchers built on them.</summary>
    public static void Release()
    {
        Action[] resets;
        lock (Resets)
        {
            resets = [.. Resets];
        }

        foreach (var reset in resets)
        {
            reset();
        }
    }

    /// <summary>Called by each holder of a pack or a matcher built on one, once.</summary>
    public static void Register(Action reset)
    {
        ArgumentNullException.ThrowIfNull(reset);
        lock (Resets)
        {
            Resets.Add(reset);
        }
    }

    public static ResettableLazy<T> Lazy<T>(Func<T> factory)
        where T : class
    {
        var lazy = new ResettableLazy<T>(factory);
        Register(lazy.Reset);
        return lazy;
    }
}
