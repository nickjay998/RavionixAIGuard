using Ravionix.AIGuard.Core.Memory;
using Ravionix.AIGuard.Core.Secrets;
using Ravionix.AIGuard.Core.Tests.Support;
using Ravionix.AIGuard.Core.Views;
using Shouldly;

namespace Ravionix.AIGuard.Core.Tests.Memory;

/// <summary>
/// F10.1: letting the rule packs go (AI Guard in the notification area) frees their matchers' caches, and the next use
/// loads them again: masking and detection work as before. Tests timed per input that use the shared caches join this
/// collection, so a release here never lands in the middle of their run (F22b: the rebuild takes over a second).
/// </summary>
[Collection(Collection)]
public sealed class RuleCachesTests
{
    public const string Collection = "Shared rule caches";

    [Fact]
    public void AfterReleaseThePacksAreNewAndStillFindKeys()
    {
        var token = new FakeSecrets(seed: 21).OpenAi();
        var before = SecretRulePack.Embedded;
        PermissionText.Mask($"curl -H 'Authorization: Bearer {token}'", out var maskedBefore).ShouldNotContain(token[^12..]);
        maskedBefore.ShouldBeTrue();

        RuleCaches.Release();

        SecretRulePack.Embedded.ShouldNotBeSameAs(before, "a fresh pack, so the old matchers and their caches can go");
        PermissionText.Mask($"curl -H 'Authorization: Bearer {token}'", out var maskedAfter).ShouldNotContain(token[^12..]);
        maskedAfter.ShouldBeTrue();
        new SecretDetector(SecretRulePack.Embedded, FixedFingerprintSalt.Random()).Scan($"OPENAI_API_KEY={token}").ShouldNotBeEmpty();
    }
}
