using System.Reflection;
using Ravionix.AIGuard.Desktop.ViewModels;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Desktop;

/// <summary>
/// F18 (accessibility): a list shows a view model through its template, but a screen reader names the row by the item
/// itself. So every view model with words for screen readers (AutomationName) reads out those words, never its type.
/// </summary>
public sealed class AccessibleNamesTests
{
    [Fact]
    public void EveryViewModelWithAnAccessibleNameReadsItOut()
    {
        var missing = typeof(MainViewModel).Assembly.GetTypes()
            .Where(t => t.Namespace == typeof(MainViewModel).Namespace && t.GetProperty("AutomationName", BindingFlags.Public | BindingFlags.Instance) is { PropertyType: var p } && p == typeof(string))
            .Where(t => t.GetMethod(nameof(ToString), Type.EmptyTypes)?.DeclaringType != t)
            .Select(t => t.Name)
            .ToList();

        missing.ShouldBeEmpty("override ToString to return AutomationName");
    }
}
