using System.Windows;
using System.Windows.Media;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// F14 left menu: each section (a TabItem, so arrow keys, access keys and the selected-tab binding stay as they
/// were) carries its icon and an optional red count badge, drawn by the MenuTab style.
/// </summary>
public static class Menu
{
    public static readonly DependencyProperty IconProperty =
        DependencyProperty.RegisterAttached("Icon", typeof(Geometry), typeof(Menu), new PropertyMetadata(null));

    /// <summary>The count in the badge; nothing shows at zero.</summary>
    public static readonly DependencyProperty BadgeProperty =
        DependencyProperty.RegisterAttached("Badge", typeof(int), typeof(Menu), new PropertyMetadata(0));

    /// <summary>F14.1: a red badge for a count that needs attention; otherwise a neutral one.</summary>
    public static readonly DependencyProperty BadgeAlertProperty =
        DependencyProperty.RegisterAttached("BadgeAlert", typeof(bool), typeof(Menu), new PropertyMetadata(false));

    /// <summary>F14.1: a small red dot on the icon ("one or more at full control").</summary>
    public static readonly DependencyProperty DotProperty =
        DependencyProperty.RegisterAttached("Dot", typeof(bool), typeof(Menu), new PropertyMetadata(false));

    /// <summary>F14.1: what the badge counts, in words ("9 agents, 1 with full control"), for the tooltip and screen readers.</summary>
    public static readonly DependencyProperty BadgeTextProperty =
        DependencyProperty.RegisterAttached("BadgeText", typeof(string), typeof(Menu), new PropertyMetadata(null));

    public static bool GetBadgeAlert(DependencyObject element) => element is not null && (bool)element.GetValue(BadgeAlertProperty);

    public static void SetBadgeAlert(DependencyObject element, bool value) => element?.SetValue(BadgeAlertProperty, value);

    public static bool GetDot(DependencyObject element) => element is not null && (bool)element.GetValue(DotProperty);

    public static void SetDot(DependencyObject element, bool value) => element?.SetValue(DotProperty, value);

    public static string? GetBadgeText(DependencyObject element) => (string?)element?.GetValue(BadgeTextProperty);

    public static void SetBadgeText(DependencyObject element, string? value) => element?.SetValue(BadgeTextProperty, value);

    public static Geometry? GetIcon(DependencyObject element) => (Geometry?)element?.GetValue(IconProperty);

    public static void SetIcon(DependencyObject element, Geometry? value) => element?.SetValue(IconProperty, value);

    public static int GetBadge(DependencyObject element) => element is null ? 0 : (int)element.GetValue(BadgeProperty);

    public static void SetBadge(DependencyObject element, int value) => element?.SetValue(BadgeProperty, value);
}
