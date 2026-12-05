using System.Windows;
using System.Windows.Media;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// The F6 look on a window: the WPF Fluent theme in dark mode with the colours in Theme.xaml, or, when Windows
/// High Contrast is on, the classic theme and the user's system colours for every brush key. It follows the
/// High Contrast switch while the window is open.
/// </summary>
public static class Theme
{
    /// <summary>Every brush key in Theme.xaml, mapped to the system colour that plays the same part.</summary>
    public static IReadOnlyDictionary<string, Func<Brush>> HighContrastBrushes { get; } = new Dictionary<string, Func<Brush>>(StringComparer.Ordinal)
    {
        ["Brush.Ground"] = () => SystemColors.WindowBrush,
        ["Brush.Bar"] = () => SystemColors.WindowBrush,
        ["Brush.Surface"] = () => SystemColors.WindowBrush,
        ["Brush.Raised"] = () => SystemColors.WindowBrush,
        ["Brush.Line"] = () => SystemColors.WindowTextBrush,
        ["Brush.LineStrong"] = () => SystemColors.WindowTextBrush,
        ["Brush.Text"] = () => SystemColors.WindowTextBrush,
        ["Brush.TextSoft"] = () => SystemColors.WindowTextBrush,
        ["Brush.TextMuted"] = () => SystemColors.WindowTextBrush,
        ["Brush.Accent"] = () => SystemColors.HighlightBrush,
        ["Brush.AccentHover"] = () => SystemColors.HighlightBrush,
        ["Brush.OnAccent"] = () => SystemColors.HighlightTextBrush,
        ["Brush.Link"] = () => SystemColors.HotTrackBrush,
        ["Brush.Clear"] = () => SystemColors.WindowTextBrush,
        ["Brush.Check"] = () => SystemColors.WindowTextBrush,
        ["Brush.Urgent"] = () => SystemColors.WindowTextBrush,
        ["Brush.MediumBack"] = () => SystemColors.WindowBrush,
        ["Brush.MediumText"] = () => SystemColors.WindowTextBrush,
        ["Brush.HighBack"] = () => SystemColors.WindowBrush,
        ["Brush.HighText"] = () => SystemColors.WindowTextBrush,
        ["Brush.NoteBack"] = () => SystemColors.WindowBrush,
        ["Brush.NoteText"] = () => SystemColors.WindowTextBrush,
        ["Brush.RemovedBack"] = () => SystemColors.WindowBrush,
        ["Brush.RemovedText"] = () => SystemColors.WindowTextBrush,
        ["Brush.AddedBack"] = () => SystemColors.WindowBrush,
        ["Brush.AddedText"] = () => SystemColors.WindowTextBrush,
        ["Brush.InfoBack"] = () => SystemColors.WindowBrush,
        ["Brush.InfoText"] = () => SystemColors.WindowTextBrush,
        ["Brush.Scrim"] = () => SystemColors.WindowBrush,
        ["Brush.PillLine"] = () => SystemColors.WindowTextBrush,
        ["Brush.LevelGreen"] = () => SystemColors.WindowTextBrush,
        ["Brush.LevelYellow"] = () => SystemColors.WindowTextBrush,
        ["Brush.LevelOrange"] = () => SystemColors.WindowTextBrush,
        ["Brush.LevelRed"] = () => SystemColors.WindowTextBrush,
        ["Brush.LevelGrey"] = () => SystemColors.WindowTextBrush,
        ["Brush.ChipGreenBack"] = () => SystemColors.WindowBrush,
        ["Brush.ChipGreenText"] = () => SystemColors.WindowTextBrush,
        ["Brush.ChipYellowBack"] = () => SystemColors.WindowBrush,
        ["Brush.ChipYellowText"] = () => SystemColors.WindowTextBrush,
        ["Brush.ChipOrangeBack"] = () => SystemColors.WindowBrush,
        ["Brush.ChipOrangeText"] = () => SystemColors.WindowTextBrush,
        ["Brush.ChipRedBack"] = () => SystemColors.WindowBrush,
        ["Brush.ChipRedText"] = () => SystemColors.WindowTextBrush,

        // F14 Aurora glass.
        ["Brush.TextFaint"] = () => SystemColors.WindowTextBrush,
        ["Brush.Aside"] = () => SystemColors.WindowBrush,
        ["Brush.GlassLine"] = () => SystemColors.WindowTextBrush,
        ["Brush.RowFill"] = () => SystemColors.WindowBrush,
        ["Brush.MenuBar"] = () => SystemColors.HighlightBrush,
        ["Brush.Badge"] = () => SystemColors.HighlightBrush,
        ["Brush.BadgeText"] = () => SystemColors.HighlightTextBrush,
        ["Brush.ChipIcon"] = () => SystemColors.WindowTextBrush,
        ["Brush.BadgeNeutral"] = () => SystemColors.WindowBrush,
        ["Brush.BadgeNeutralText"] = () => SystemColors.WindowTextBrush,
        ["Brush.Meter"] = () => SystemColors.WindowTextBrush,
        ["Brush.MeterPin"] = () => SystemColors.HighlightBrush,
        ["Brush.MeterDash"] = () => SystemColors.WindowTextBrush,
        ["Brush.OnGuard"] = () => SystemColors.WindowTextBrush,
        ["Brush.SwitchOff"] = () => SystemColors.WindowBrush,
        ["Brush.SwitchKnob"] = () => SystemColors.HighlightTextBrush,
        ["Brush.SwitchKnobOff"] = () => SystemColors.WindowTextBrush,
        ["Brush.UrgentSoft"] = () => SystemColors.WindowTextBrush,
        ["Brush.CheckSoft"] = () => SystemColors.WindowTextBrush,
        ["Brush.ClearSoft"] = () => SystemColors.WindowTextBrush,
        ["Brush.Glass"] = () => SystemColors.WindowBrush,
        ["Brush.AccentGradient"] = () => SystemColors.HighlightBrush,
        ["Brush.MenuActive"] = () => SystemColors.HighlightBrush,
        ["Brush.Brand"] = () => SystemColors.WindowTextBrush,
        ["Brush.GlowViolet"] = () => Brushes.Transparent,
        ["Brush.GlowCyan"] = () => Brushes.Transparent,
        ["Brush.GlowPink"] = () => Brushes.Transparent,
        ["Brush.OperatorGlow"] = () => Brushes.Transparent,
        ["Brush.FadeMask"] = () => Brushes.Black,
        ["Brush.RingUrgent"] = () => SystemColors.WindowTextBrush,
        ["Brush.RingCheck"] = () => SystemColors.WindowTextBrush,
        ["Brush.RingClear"] = () => SystemColors.WindowTextBrush,
        ["Brush.PillUrgent"] = () => SystemColors.WindowBrush,
        ["Brush.PillCheck"] = () => SystemColors.WindowBrush,
        ["Brush.PillClear"] = () => SystemColors.WindowBrush,
        ["Brush.PillUrgentText"] = () => SystemColors.WindowTextBrush,
        ["Brush.PillCheckText"] = () => SystemColors.WindowTextBrush,
        ["Brush.PillClearText"] = () => SystemColors.WindowTextBrush,
        ["Brush.CountSerious"] = () => SystemColors.WindowTextBrush,
        ["Brush.CountCheck"] = () => SystemColors.WindowTextBrush,
        ["Brush.SweepCone"] = () => SystemColors.WindowBrush,
        ["Brush.SwitchOn"] = () => SystemColors.HighlightBrush,
        ["Brush.ChipAgents"] = () => SystemColors.WindowBrush,
        ["Brush.ChipAddOns"] = () => SystemColors.WindowBrush,
        ["Brush.ChipKeys"] = () => SystemColors.WindowBrush,
        ["Brush.ChipFakes"] = () => SystemColors.WindowBrush,
    };

    /// <summary>F14: the glows and the operator art; hidden in High Contrast.</summary>
    public const string DecorKey = "Visibility.Decor";

    /// <summary>Applies the look now and again whenever High Contrast is turned on or off.</summary>
    public static void Apply(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        Refresh(window, SystemParameters.HighContrast);

        void OnChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(SystemParameters.HighContrast))
            {
                window.Dispatcher.Invoke(() => Refresh(window, SystemParameters.HighContrast));
            }
        }

        SystemParameters.StaticPropertyChanged += OnChanged;
        window.Closed += (_, _) => SystemParameters.StaticPropertyChanged -= OnChanged;
    }

    /// <summary>The dark look, or the system colours. Public so the High Contrast look can be checked without changing the PC's setting.</summary>
    public static void Refresh(Window window, bool highContrast)
    {
        ArgumentNullException.ThrowIfNull(window);
#pragma warning disable WPF0001 // The Fluent theme (ThemeMode) is marked experimental; it is the base the owner chose for F6.
        if (highContrast)
        {
            foreach (var (key, brush) in HighContrastBrushes)
            {
                window.Resources[key] = brush();
            }

            window.Resources[DecorKey] = Visibility.Collapsed;

            SetThemeMode(window, ThemeMode.None);
        }
        else
        {
            foreach (var key in HighContrastBrushes.Keys)
            {
                window.Resources.Remove(key);
            }

            window.Resources.Remove(DecorKey);

            SetThemeMode(window, ThemeMode.Dark);
        }
    }

    /// <summary>The app's theme when there is an app (styles are based on it), else the window's own.</summary>
    private static void SetThemeMode(Window window, ThemeMode mode)
    {
        if (Application.Current is { } app)
        {
            app.ThemeMode = mode;
        }
        else
        {
            window.ThemeMode = mode;
        }
#pragma warning restore WPF0001
    }
}
