using System.Windows;
using System.Windows.Media;
using Ravionix.AIGuard.Core.Views;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// F14 freedom meter: one green-to-red bar with a white pin at the level (asks first 6%, some freedom 40%, a lot of
/// freedom 72%, full control 96%), and a dashed grey bar for "Can't tell". The level is always in words next to it;
/// the meter only adds to that. Its brushes come from the theme, so High Contrast swaps them like every other.
/// </summary>
public sealed class FreedomMeter : FrameworkElement
{
    public static readonly DependencyProperty LevelProperty = DependencyProperty.Register(
        nameof(Level), typeof(AgentLevel), typeof(FreedomMeter), new FrameworkPropertyMetadata(AgentLevel.CantTell, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty BarBrushProperty = DependencyProperty.Register(
        nameof(BarBrush), typeof(Brush), typeof(FreedomMeter), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty PinBrushProperty = DependencyProperty.Register(
        nameof(PinBrush), typeof(Brush), typeof(FreedomMeter), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty DashBrushProperty = DependencyProperty.Register(
        nameof(DashBrush), typeof(Brush), typeof(FreedomMeter), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public AgentLevel Level
    {
        get => (AgentLevel)GetValue(LevelProperty);
        set => SetValue(LevelProperty, value);
    }

    public Brush? BarBrush
    {
        get => (Brush?)GetValue(BarBrushProperty);
        set => SetValue(BarBrushProperty, value);
    }

    public Brush? PinBrush
    {
        get => (Brush?)GetValue(PinBrushProperty);
        set => SetValue(PinBrushProperty, value);
    }

    public Brush? DashBrush
    {
        get => (Brush?)GetValue(DashBrushProperty);
        set => SetValue(DashBrushProperty, value);
    }

    /// <summary>Where the pin sits, as a share of the bar; null for "Can't tell".</summary>
    public static double? PinAt(AgentLevel level) => level switch
    {
        AgentLevel.AsksFirst => 0.06,
        AgentLevel.SomeFreedom => 0.40,
        AgentLevel.ALotOfFreedom => 0.72,
        AgentLevel.FullControl => 0.96,
        _ => null,
    };

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 120 : availableSize.Width, double.IsNaN(Height) ? 8 : Height);

    protected override void OnRender(DrawingContext drawingContext)
    {
        ArgumentNullException.ThrowIfNull(drawingContext);
        var width = ActualWidth;
        var height = ActualHeight;
        if (width <= 0 || height <= 0)
        {
            return;
        }

        var radius = height / 2;
        if (PinAt(Level) is not { } at)
        {
            // "Can't tell": dashes, no pin.
            for (var x = 0.0; x < width; x += 16)
            {
                drawingContext.DrawRoundedRectangle(DashBrush, null, new Rect(x, 0, Math.Min(10, width - x), height), radius, radius);
            }

            return;
        }

        drawingContext.DrawRoundedRectangle(BarBrush, null, new Rect(0, 0, width, height), radius, radius);
        var pin = Math.Clamp((at * width) - 2, 0, width - 4);
        drawingContext.PushOpacity(0.18);
        drawingContext.DrawRoundedRectangle(PinBrush, null, new Rect(pin - 3, -8, 10, height + 16), 4, 4);
        drawingContext.Pop();
        drawingContext.DrawRoundedRectangle(PinBrush, null, new Rect(pin, -5, 4, height + 10), 2, 2);
    }
}
