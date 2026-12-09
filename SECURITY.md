# Security policy

Tiny Bouncer is a firewall, and reports about its security are welcome.

## Reporting a vulnerability

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/nkootstra/tinybouncer/security/advisories/new).
Do not open a public issue, pull request or discussion for a suspected vulnerability.

Include what you found, how to reproduce it, and the version or commit you tested. You will get a
reply in the advisory thread, and credit in the published advisory if you want it.

## What counts

Reports of particular interest:

- A way for an agent, script or unprivileged process to widen network access without a person
  approving it.
- A way to gain a higher Control API role than the caller's code signature and user allow.
- Traffic that bypasses a deny rule, or a rule that matches a different program than it names.
- Crashes or hangs in the filter that cut off or open up networking.
- Traffic data leaving the device.

## Supported versions

Tiny Bouncer has no releases yet. Until it does, fixes land on `main`.
