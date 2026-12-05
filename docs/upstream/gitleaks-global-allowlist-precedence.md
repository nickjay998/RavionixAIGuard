# Draft upstream issue: global allow-list `(?i)^true|false|null$` lets through keys containing "false"

**Status:** not to be filed. It's already reported upstream as https://github.com/gitleaks/gitleaks/issues/2293
(open), with the same grouping fix in https://github.com/gitleaks/gitleaks/pull/2294 (open, approved by a reviewer),
checked 2026-10-28. Kept as our record of the repro and cause. Any comment upstream is the owner's decision.
**Target:** https://github.com/gitleaks/gitleaks/issues
**Checked against:** v8.30.1 (commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e) and `master` on 2026-10-28; both have it.
**Our local fix:** `tools/secret-rules/convert.py` `LOCAL_FIXES["globalAllowlist"]` (F22b, design note section 45).

---

**Title:** Global allowlist regex `(?i)^true|false|null$` allows any secret containing "false" or ending in "null"

**Description**

`config/gitleaks.toml` has this in the global `[allowlist]` regexes:

```
'''(?i)^true|false|null$''',
```

Alternation binds more loosely than the anchors, so this parses as `^true` OR `false` OR `null$`. That means it matches:

- any secret that starts with "true",
- any secret that contains "false" anywhere,
- any secret that ends with "null",

all case-insensitive. The intent looks like "the secret is exactly true, false or null".

Random keys hit this. A 40-character `[A-Za-z0-9]` secret, with each letter matching at 2 in 62 (either case):

- contains "false": about 36 × (1/31)^5 ≈ 1.26e-6;
- ends with "null": about (1/31)^4 ≈ 1.08e-6;
- starts with "true": about (1/31)^4 ≈ 1.08e-6.

That's about 3.4e-6 in all, roughly 1 in 290,000. Those secrets are silently dropped by every rule.

**Reproduce**

Build a Stripe-shaped test key at runtime (so this issue holds no key) and scan it:

```sh
key="sk_live_$(head -c 200 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 7)FAlse$(head -c 200 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 20)"
printf 'STRIPE_KEY=%s\n' "$key" > leak.env
gitleaks dir leak.env -v      # no finding
```

Replace `FAlse` with five other letters and the same command reports `stripe-access-token`.

**Cause**

Operator precedence in the regex: `^` binds to `true` and `$` to `null` only.

**Suggested fix**

```
'''(?i)^(?:true|false|null)$''',
```

We carry this change locally and found no new false positives in our own test fixtures. The bare values `true`, `false`
and `null` are still allowed.

**How we found it:** property-based fuzzing that plants fake keys in mutated text and checks they're always reported.
