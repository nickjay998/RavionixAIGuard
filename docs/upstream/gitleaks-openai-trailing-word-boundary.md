# Draft upstream issue: `openai-api-key` misses keys that end in "-"

**Status:** not to be filed. It's already addressed upstream by https://github.com/gitleaks/gitleaks/pull/2240 (open,
"fix(rules): detect legacy and service-account OpenAI API keys"), checked 2026-10-28. Its thread says the new pattern
has no trailing `\b`; we read that in the thread, not in the diff. Kept as our record of the repro and cause. Any
comment upstream is the owner's decision.
**Target:** https://github.com/gitleaks/gitleaks/issues
**Checked against:** v8.30.1 (commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e) and `master` on 2026-10-28; both have it.
**Our local fix:** `tools/secret-rules/convert.py` `LOCAL_FIXES["openai-api-key"]` (F22b, design note section 45).

---

**Title:** `openai-api-key` never matches a project/service-account/admin key whose last character is `-`

**Description**

The first alternative of the `openai-api-key` regex ends:

```
...T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)
```

The key's last character class includes `-`. When the key ends in `-`, the `\b` needs a word character on one side.
But `-` is not one, and neither is anything the terminator group accepts after it (a quote, whitespace, `;`, `\n`, or
the end). So there is no word boundary and the match fails. About 1 in 64 such keys end in `-`, and none of them are
reported.

**Reproduce**

Build a key-shaped test value at runtime (so this issue holds no key):

```sh
r() { head -c 400 /dev/urandom | tr -dc 'A-Za-z0-9_' | head -c "$1"; }
key="sk-proj-$(r 74)T3BlbkFJ$(r 73)-"
printf 'OPENAI_API_KEY="%s"\n' "$key" > leak.env
gitleaks dir leak.env -v      # no finding
```

Change the last character from `-` to `A` and `openai-api-key` is reported.

**Cause**

The trailing `\b` after the first alternative. The terminator group after it already makes sure the key ends there,
so the `\b` only removes matches. (The second, legacy alternative has no `\b` and isn't affected.)

**Suggested fix**

Drop that `\b`:

```
...(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\x60'"\s;]|\\[nr]|$)
```

**How we found it:** property-based fuzzing that plants fake keys in mutated text and checks they're always reported.
