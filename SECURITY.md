# Security policy

Ravionix AI Guard is a **free, open-source project by Nick J.**, part of RAVIONIX. Genuine builds come only from the
official GitHub releases or ravionix.com.

The full policy is at **https://ravionix.com/legal/responsible-disclosure**. This page follows it and adds what is
specific to AI Guard.

## Reporting a vulnerability

Email **security@ravionix.com** with:

- what you found and why it matters,
- the steps to reproduce it (the AI Guard version, your Windows version, and any files involved),
- whether you would like to be thanked by name, and how.

Please don't open a public issue for a vulnerability, and please don't include real secrets, keys or personal data in
your report; a made-up value is enough to show the problem.

## What happens next

Reports are reviewed in the order they arrive. Valid reports are confirmed, assessed for severity and fixed in a
future release. Please allow a reasonable period for a fix before any public disclosure.

## Supported versions

AI Guard is in preview. Only the **latest beta release** receives security fixes; please update before reporting.

## Safe harbour

We will not pursue legal action for good-faith research that respects this policy: no violation of anyone's privacy, no
destruction of data, no degradation of anyone's service, and access only to the data needed to show the problem. If
you're unsure whether something is in bounds, ask us first at the same address.

## Out of scope

From the full policy:

- findings from automated scanners without a demonstrated impact,
- social engineering of RAVIONIX staff or customers,
- denial-of-service testing against production systems,
- problems in third-party services or software (please report those to their vendor; we're glad to hear about them if
  they affect what AI Guard reports).

Known limits of AI Guard, written down in the app (Protection page) and in `docs/design-note.md`:

- **A program running as the same Windows user** can close AI Guard or change its files. AI Guard notices changes to its
  records and tells you, but can't prevent them. Running AI agents under a separate Windows account is the answer, and
  the app explains how.
- **Antivirus-grade self-protection** (an early-launch anti-malware driver, protected process light) needs Microsoft's
  antivirus programme, which AI Guard is not part of.
- **What a scan can't see**, as listed in the app ("What this scan can't see"): for example, conversations, which it
  never opens by design.
