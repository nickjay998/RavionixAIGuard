using System.Text;

namespace Ravionix.AIGuard.Core.Json;

/// <summary>RFC 6901 JSON pointers, used as the "key" half of every finding location.</summary>
public static class JsonPointer
{
    public static string Of(params object[] segments)
    {
        ArgumentNullException.ThrowIfNull(segments);

        var builder = new StringBuilder();
        foreach (var segment in segments)
        {
            builder.Append('/').Append(Escape(Convert.ToString(segment, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty));
        }

        return builder.ToString();
    }

    public static string Append(string basePath, params object[] segments) => (basePath ?? string.Empty) + Of(segments);

    public static string Escape(string segment) =>
        segment.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);
}
