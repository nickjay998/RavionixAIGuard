using Microsoft.Win32;

namespace Ravionix.AIGuard.Core.Policy;

public enum PolicyHive
{
    LocalMachine = 0,
    CurrentUser = 1,
}

public enum PolicyValueStatus
{
    Ok = 0,
    NotFound = 1,

    /// <summary>Present but not REG_SZ / REG_EXPAND_SZ. Claude Code treats that as a parse failure.</summary>
    WrongType = 2,

    TooLarge = 3,
    AccessDenied = 4,
}

/// <summary>A string value read from a policy key. <see cref="DisplayPath"/> is the finding location.</summary>
public sealed record PolicyValue(PolicyHive Hive, string SubKey, string ValueName, PolicyValueStatus Status, string? Value)
{
    public string DisplayPath => $"{(Hive == PolicyHive.LocalMachine ? "HKLM" : "HKCU")}\\{SubKey}";
}

/// <summary>Read-only access to policy registry values. Faked in tests.</summary>
public interface IPolicyRegistry
{
    PolicyValue ReadString(PolicyHive hive, string subKey, string valueName, int maxChars);

    /// <summary>Reads a REG_DWORD (or a numeric string) as its decimal text in <see cref="PolicyValue.Value"/>.</summary>
    PolicyValue ReadDword(PolicyHive hive, string subKey, string valueName);

    /// <summary>Names of a key's subkeys, at most <paramref name="max"/>. Empty when the key is missing or unreadable.</summary>
    IReadOnlyList<string> SubKeyNames(PolicyHive hive, string subKey, int max);

    /// <summary>F12: names of a key's values, at most <paramref name="max"/> (the compatibility "Layers" key lists programs by value name).</summary>
    IReadOnlyList<string> ValueNames(PolicyHive hive, string subKey, int max) => [];
}

/// <summary>
/// Reads policy values from the real registry, read-only, 64-bit view, without expanding environment
/// references (the raw text is what Claude Code parses).
/// </summary>
public sealed class WindowsPolicyRegistry : IPolicyRegistry
{
    public PolicyValue ReadString(PolicyHive hive, string subKey, string valueName, int maxChars)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.NotFound, null);
        }

        try
        {
            using var root = RegistryKey.OpenBaseKey(
                hive == PolicyHive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
                RegistryView.Registry64);
            using var key = root.OpenSubKey(subKey, writable: false);

            if (key is null)
            {
                return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.NotFound, null);
            }

            var kind = key.GetValueNames().Contains(valueName, StringComparer.OrdinalIgnoreCase)
                ? key.GetValueKind(valueName)
                : RegistryValueKind.None;

            if (kind == RegistryValueKind.None)
            {
                return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.NotFound, null);
            }

            if (kind is not (RegistryValueKind.String or RegistryValueKind.ExpandString))
            {
                return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.WrongType, null);
            }

            var value = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            if (value is not null && value.Length > maxChars)
            {
                return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.TooLarge, null);
            }

            return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.Ok, value);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.AccessDenied, null);
        }
    }

    public IReadOnlyList<string> ValueNames(PolicyHive hive, string subKey, int max)
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        try
        {
            using var root = RegistryKey.OpenBaseKey(
                hive == PolicyHive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
                RegistryView.Registry64);
            using var key = root.OpenSubKey(subKey, writable: false);
            return key is null ? [] : key.GetValueNames().Take(max).ToList();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return [];
        }
    }

    public IReadOnlyList<string> SubKeyNames(PolicyHive hive, string subKey, int max)
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        try
        {
            using var root = RegistryKey.OpenBaseKey(
                hive == PolicyHive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
                RegistryView.Registry64);
            using var key = root.OpenSubKey(subKey, writable: false);
            return key is null ? [] : key.GetSubKeyNames().Take(max).ToList();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return [];
        }
    }

    public PolicyValue ReadDword(PolicyHive hive, string subKey, string valueName)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.NotFound, null);
        }

        try
        {
            using var root = RegistryKey.OpenBaseKey(
                hive == PolicyHive.LocalMachine ? RegistryHive.LocalMachine : RegistryHive.CurrentUser,
                RegistryView.Registry64);
            using var key = root.OpenSubKey(subKey, writable: false);
            if (key is null || !key.GetValueNames().Contains(valueName, StringComparer.OrdinalIgnoreCase))
            {
                return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.NotFound, null);
            }

            return key.GetValue(valueName) switch
            {
                int number => new PolicyValue(hive, subKey, valueName, PolicyValueStatus.Ok, number.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                long number => new PolicyValue(hive, subKey, valueName, PolicyValueStatus.Ok, number.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                string text when text.Length <= 32 => new PolicyValue(hive, subKey, valueName, PolicyValueStatus.Ok, text.Trim()),
                _ => new PolicyValue(hive, subKey, valueName, PolicyValueStatus.WrongType, null),
            };
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return new PolicyValue(hive, subKey, valueName, PolicyValueStatus.AccessDenied, null);
        }
    }
}
