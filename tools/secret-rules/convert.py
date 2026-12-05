"""
Converts the gitleaks rule file into the secret rule pack the scanner loads.

Dev-time tool, never shipped or run by the product. Usage:

    python tools/secret-rules/convert.py <path-to-gitleaks.toml> src/Ravionix.AIGuard.Core/Secrets/gitleaks-rules.json

Source: https://github.com/gitleaks/gitleaks, config/gitleaks.toml at tag v8.30.1
(commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e). Licence: MIT, Copyright (c) 2019 Zachary Rice.
The licence text is kept in THIRD-PARTY-NOTICES.md.

Kept: id, description, regex, keywords, entropy, secretGroup, rule allowlists (regexes, stopwords,
regexTarget), and the global allowlist regexes and stopwords. Dropped: path-only rules and path
allowlists (the scanner decides which files to read itself) and anything that verifies a secret
online (gitleaks has none in this file; the product has no network code).

LOCAL_FIXES are the only changes to upstream patterns. Each replaces one exact substring of a rule's pattern (or, for
"globalAllowlist", one whole global allow-list regex), must match exactly once, and is listed in the pack's
"localFixes" with its reason. LOCAL_ENTROPY changes a rule's entropy floor the same way: it fails if upstream's floor
differs, and is listed in "localFixes" too.
"""

import json
import sys
import tomllib

SOURCE = {
    "name": "gitleaks",
    "url": "https://github.com/gitleaks/gitleaks",
    "file": "config/gitleaks.toml",
    "version": "v8.30.1",
    "commit": "83d9cd684c87d95d656c1458ef04895a7f1cbd8e",
    "license": "MIT",
    "copyright": "Copyright (c) 2019 Zachary Rice",
}


# F22b (found by fuzzing): the OpenAI rule ends its key with \b before the terminator group. A key whose last
# character is "-" has no word boundary before a quote, bracket or newline, so it was never found. The terminator
# group already requires a quote, space, ";", "\n" or the end straight after the key, so the \b only loses matches.
LOCAL_FIXES = {
    "openai-api-key": (
        r"{58})\b|sk-",
        r"{58})|sk-",
        "Dropped the trailing \\b: a key ending in '-' was never found; the terminator group already ends the key.",
    ),
    # F22b (found by fuzzing): "^true|false|null$" parses as "^true" or "false" or "null$", so any key containing
    # "false" or ending in "null" (any case) was allow-listed. The intent is the bare words only.
    "globalAllowlist": (
        r"(?i)^true|false|null$",
        r"(?i)^(?:true|false|null)$",
        "Grouped the alternatives: a key containing 'false' or ending in 'null' was allow-listed; only the bare words are meant.",
    ),
}

# F22b.1 (Advisor decision): an entropy floor of 3 skipped about 1 in 5,000 random AWS access key IDs. The AKIA/ASIA +
# 16 base-32 format is already strict, and 2.0 missed none of 2,000,000 random IDs (lowest 2.66) while still skipping
# filler placeholders such as AKIAXXXXXXXXXXXXXXXX (1.02). The ...EXAMPLE allow-list stays. Other rules keep upstream's
# floors. Each entry is (upstream floor, local floor, reason) and fails if upstream's floor changes.
LOCAL_ENTROPY = {
    "aws-access-token": (
        3,
        2.0,
        "Entropy floor 3 lowered to 2: about 1 in 5,000 random AWS access key IDs fell under 3 and were missed; 2 still skips filler placeholders.",
    ),
}


def allowlist(entry):
    return {
        "regexes": entry.get("regexes", []),
        "stopwords": entry.get("stopwords", []),
        "regexTarget": entry.get("regexTarget", "secret"),
    }


def main(source_path, output_path):
    with open(source_path, "rb") as f:
        data = tomllib.load(f)

    rules = []
    skipped = []
    for rule in data["rules"]:
        if "regex" not in rule:
            skipped.append(rule["id"])
            continue

        regex = rule["regex"]
        if rule["id"] in LOCAL_FIXES:
            old, new, _ = LOCAL_FIXES[rule["id"]]
            if regex.count(old) != 1:
                raise SystemExit(f"local fix for {rule['id']} no longer matches the upstream pattern")
            regex = regex.replace(old, new)

        entropy = rule.get("entropy")
        if rule["id"] in LOCAL_ENTROPY:
            upstream, local, _ = LOCAL_ENTROPY[rule["id"]]
            if entropy != upstream:
                raise SystemExit(f"local entropy fix for {rule['id']} no longer matches the upstream floor")
            entropy = local

        rules.append({
            "id": rule["id"],
            "description": rule["description"],
            "regex": regex,
            "keywords": [k.lower() for k in rule.get("keywords", [])],
            "entropy": entropy,
            "secretGroup": rule.get("secretGroup"),
            "allowlists": [allowlist(a) for a in rule.get("allowlists", []) if "paths" not in a or a.get("regexes") or a.get("stopwords")],
        })

    global_regexes = list(data.get("allowlist", {}).get("regexes", []))
    old, new, _ = LOCAL_FIXES["globalAllowlist"]
    if global_regexes.count(old) != 1:
        raise SystemExit("local fix for the global allow-list no longer matches upstream")
    global_regexes[global_regexes.index(old)] = new

    pack = {
        "source": SOURCE,
        "skippedPathOnlyRules": skipped,
        "localFixes": [{"id": rule_id, "reason": reason} for rule_id, (_, _, reason) in [*LOCAL_FIXES.items(), *LOCAL_ENTROPY.items()]],
        "globalAllowlist": {
            "regexes": global_regexes,
            "stopwords": data.get("allowlist", {}).get("stopwords", []),
        },
        "rules": rules,
    }

    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(pack, f, indent=1, ensure_ascii=True)
        f.write("\n")

    print(f"{len(rules)} rules written, {len(skipped)} path-only rules skipped: {', '.join(skipped)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
