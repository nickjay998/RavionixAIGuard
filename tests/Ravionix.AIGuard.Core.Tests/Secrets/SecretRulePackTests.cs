using Ravionix.AIGuard.Core.Secrets;
using Shouldly;
using Xunit.Abstractions;

namespace Ravionix.AIGuard.Core.Tests.Secrets;

public sealed class SecretRulePackTests(ITestOutputHelper output)
{
    [Fact]
    public void TheEmbeddedPackLoadsAndAlmostEveryRuleCompilesNonBacktracking()
    {
        var pack = SecretRulePack.Embedded;

        foreach (var (id, reason) in pack.Rejected)
        {
            output.WriteLine($"rejected {id}: {reason}");
        }

        pack.SourceVersion.ShouldBe("gitleaks v8.30.1 (83d9cd6)");
        pack.Rules.Count.ShouldBeGreaterThan(200);
        pack.Rejected.ShouldBeEmpty();
        pack.Rules.Count.ShouldBe(221);
        pack.Rules.ShouldContain(r => r.Id == "anthropic-api-key");
        pack.Rules.ShouldContain(r => r.Id == "github-pat");
        pack.Rules.ShouldContain(r => r.Id == "openai-api-key");
        pack.Rules.ShouldContain(r => r.Id == "aws-access-token");
        pack.Rules.ShouldContain(r => r.Id == "generic-api-key");
        pack.Rules.ShouldContain(r => r.Id == "private-key");
        pack.Rules.ShouldAllBe(r => (r.Regex.Options & System.Text.RegularExpressions.RegexOptions.NonBacktracking) != 0);
        pack.Rules.ShouldAllBe(r => r.Regex.MatchTimeout == SecretRulePack.MatchTimeout);
    }
}
