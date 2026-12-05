using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace Ravionix.AIGuard.Desktop.Robot;

/// <summary>
/// F21: plays the robot's pre-rendered frames natively (no web engine at run time). It runs at 12 frames a second only
/// while it is on screen; with Windows' animations off, or in High Contrast, it shows one still frame. Frames are loaded
/// when a mood is first shown and kept, frozen, for the rest of the run. Decorative: screen readers skip it.
/// </summary>
public sealed class RobotView : Image
{
    public static readonly DependencyProperty MoodProperty = DependencyProperty.Register(
        nameof(Mood), typeof(RobotMood), typeof(RobotView), new PropertyMetadata(RobotMood.Calm, (d, _) => ((RobotView)d).Restart()));

    public static readonly DependencyProperty SideProperty = DependencyProperty.Register(
        nameof(Side), typeof(RobotSide), typeof(RobotView), new PropertyMetadata(RobotSide.Right, (d, _) => ((RobotView)d).Restart()));

    // Per side and mood, only when first shown, so only the frames in use are ever decoded.
    private static readonly Dictionary<(RobotSide, RobotMood), BitmapSource[]> Cache = [];

    private readonly DispatcherTimer _timer = new(DispatcherPriority.Render) { Interval = TimeSpan.FromSeconds(1.0 / RobotMoods.FramesPerSecond) };
    private long _step;

    public RobotView()
    {
        Stretch = Stretch.Uniform;
        RenderOptions.SetBitmapScalingMode(this, BitmapScalingMode.HighQuality);
        _timer.Tick += (_, _) => Show(++_step);
        IsVisibleChanged += (_, _) => Restart();
        Unloaded += (_, _) => _timer.Stop();
    }

    public RobotMood Mood
    {
        get => (RobotMood)GetValue(MoodProperty);
        set => SetValue(MoodProperty, value);
    }

    /// <summary>F21b: the edge the robot is framed for (the desktop robot's side; the left menu uses the right set).</summary>
    public RobotSide Side
    {
        get => (RobotSide)GetValue(SideProperty);
        set => SetValue(SideProperty, value);
    }

    /// <summary>F21b: whether one side's mood has been decoded (only those shown ever are).</summary>
    public static bool IsDecoded(RobotSide side, RobotMood mood) => Cache.ContainsKey((side, mood));

    /// <summary>Decorative: screen readers skip it (its state is in the words beside it).</summary>
    protected override System.Windows.Automation.Peers.AutomationPeer OnCreateAutomationPeer() => new Decorative(this);

    /// <summary>Whether the robot moves: only on screen, with Windows' animations on and not in High Contrast.</summary>
    public static bool Moves(bool visible, bool animations, bool highContrast) => visible && animations && !highContrast;

    private void Restart()
    {
        _step = 0;
        Show(0);
        if (Moves(IsVisible, SystemParameters.ClientAreaAnimation, SystemParameters.HighContrast))
        {
            _timer.Start();
        }
        else
        {
            _timer.Stop();
        }
    }

    private void Show(long step)
    {
        var frames = FramesOf(Side, Mood);
        Source = frames[RobotMoods.FrameAt(step)];
    }

    private static BitmapSource[] FramesOf(RobotSide side, RobotMood mood)
    {
        if (Cache.TryGetValue((side, mood), out var frames))
        {
            return frames;
        }

        frames = new BitmapSource[RobotMoods.Frames];
        for (var i = 0; i < frames.Length; i++)
        {
            var image = new BitmapImage();
            image.BeginInit();
            image.UriSource = new Uri($"pack://application:,,,/Ravionix.AIGuard.Desktop;component/Assets/Robot/{RobotMoods.FramePath(side, mood, i)}");
            image.CacheOption = BitmapCacheOption.OnLoad;
            image.EndInit();
            image.Freeze();
            frames[i] = image;
        }

        Cache[(side, mood)] = frames;
        return frames;
    }

    private sealed class Decorative(RobotView owner) : System.Windows.Automation.Peers.ImageAutomationPeer(owner)
    {
        protected override bool IsControlElementCore() => false;

        protected override bool IsContentElementCore() => false;
    }
}
