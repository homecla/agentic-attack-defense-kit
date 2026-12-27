# Security policy

## Reporting a problem

Please report security problems **in private**, not in a public issue: open the **Security** tab of this repository and choose **Report a vulnerability**.

If that button is not there, open an issue that only asks for a private contact, without any detail.

Useful to include: the file or rule, how to reproduce the problem, and what an attacker gains. Remove real addresses, host names, decoys and secrets from logs and examples.

This is a personal project, kept up in spare time: there is no guaranteed answer time and no reward.

## What counts

- A way to make the kit block or divert clients that did nothing, for example with a forged address
- A way to get past the ban list, or to change it without permission
- Secrets or personal data written to a log
- A decoy or honeypot that exposes something real, or that can be used to reach other systems
- A converted WAF rule that matches less than the original, when `report.md` does not say so

## What does not

- Recognising the example decoys: they are public, and meant to be replaced
- Limits already listed in [Tests and results](docs/results.md) and [Rules](docs/rules.md)
- An attacker who changes the name or the markers of a tool: the signatures are only a help

## Versions

Only the latest commit on `main` is maintained.
