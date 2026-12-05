using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;

namespace Ravionix.AIGuard.Desktop;

/// <summary>
/// F18 (accessibility): the left menu. A TabControl tells screen readers only about its tabs, and the selected page only
/// through a content host named PART_SelectedContentHost; the menu's own template also holds the product name, the Watch
/// line (with Turn on) and each page's top bar (with Scan again). This control reports those parts too, so everything a
/// sighted user can reach is in the automation tree.
/// </summary>
public sealed class SideMenuTabControl : TabControl
{
    /// <summary>The template parts that are not tabs or the page, in reading order after the tabs.</summary>
    public static IReadOnlyList<string> ExtraParts { get; } = ["MenuBrand", "MenuGuard", "PageTopBar"];

    protected override AutomationPeer OnCreateAutomationPeer() => new Peer(this);

    private sealed class Peer(SideMenuTabControl owner) : TabControlAutomationPeer(owner)
    {
        protected override List<AutomationPeer> GetChildrenCore()
        {
            var children = base.GetChildrenCore() ?? [];
            foreach (var name in ExtraParts)
            {
                if (owner.Template?.FindName(name, owner) is FrameworkElement { IsVisible: true } part)
                {
                    children.AddRange(new FrameworkElementAutomationPeer(part).GetChildren() ?? []);
                }
            }

            return children;
        }
    }
}
