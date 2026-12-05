extern alias hook;

using NetArchTest.Rules;
using Ravionix.AIGuard.Core.Results;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Architecture;

/// <summary>
/// The product promises, checked against the compiled assemblies rather than taken on trust.
/// <para>
/// The banned-API analyzer stops these calls at build time; these tests catch anything that slips
/// past it, such as a type pulled in through a new dependency.
/// </para>
/// </summary>
public sealed class PromiseArchitectureTests
{
    private static readonly System.Reflection.Assembly[] Shipping =
    [
        typeof(Result).Assembly,
        typeof(Program).Assembly,
        typeof(Ravionix.AIGuard.Native.ToolhelpProcessSnapshot).Assembly,
        typeof(Ravionix.AIGuard.Fix.FixPlanner).Assembly,
        typeof(hook::Ravionix.AIGuard.Hook.Program).Assembly,
    ];

    [Fact]
    public void CoreHasNoUiDependency()
    {
        var result = Types.InAssembly(typeof(Result).Assembly)
            .ShouldNot()
            .HaveDependencyOnAny("System.Windows", "System.Xaml", "PresentationFramework", "PresentationCore", "WindowsBase", "Microsoft.UI")
            .GetResult();

        result.IsSuccessful.ShouldBeTrue(Describe(result));
    }

    /// <summary>Promise 4: nothing leaves the PC. v1 contains no network code at all.</summary>
    [Fact]
    public void NoShippingAssemblyUsesNetworkTypes()
    {
        foreach (var assembly in Shipping)
        {
            var result = Types.InAssembly(assembly)
                .ShouldNot()
                .HaveDependencyOnAny("System.Net.Http", "System.Net.Sockets", "System.Net.WebClient", "System.Net.WebRequest", "System.Net.Dns", "System.Net.NetworkInformation")
                .GetResult();

            result.IsSuccessful.ShouldBeTrue($"{assembly.GetName().Name}: {Describe(result)}");
        }
    }

    /// <summary>Promise 6: the scanner runs nothing it reads, so it never starts a process.</summary>
    [Fact]
    public void NoShippingAssemblyStartsProcesses()
    {
        foreach (var assembly in Shipping)
        {
            var result = Types.InAssembly(assembly)
                .ShouldNot()
                .HaveDependencyOnAny("System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo")
                .GetResult();

            result.IsSuccessful.ShouldBeTrue($"{assembly.GetName().Name}: {Describe(result)}");
        }
    }

    private static string Describe(TestResult result) =>
        result.FailingTypeNames is null ? string.Empty : string.Join(", ", result.FailingTypeNames);
}
