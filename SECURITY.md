# Security Policy

## Supported version

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| Earlier prereleases | No |

Security fixes target the latest `1.0.x` release and the `main` branch.

## Reporting a vulnerability

Do not open a public issue containing exploit details, private keys, recovery keys,
passwords, passphrases, certificate material, vault files, or encrypted backups.

Use GitHub Private Vulnerability Reporting when it is enabled for this repository.
Otherwise, contact the repository owner privately and provide:

- the affected version and platform;
- a concise impact description;
- safe reproduction steps using disposable test material;
- relevant redacted logs or diagnostics;
- any proposed mitigation.

Never send real production certificate material. Allow the maintainer reasonable
time to confirm and address the issue before public disclosure.

## Expected response process

The maintainer will aim to acknowledge a valid report within seven calendar days,
confirm scope and severity after reproduction, coordinate a remediation and release
timeline, and credit the reporter when requested. These are best-effort targets for
a volunteer open-source project, not a service-level agreement.

Do not disclose the report publicly until a fix is available or a disclosure plan is
agreed. If Private Vulnerability Reporting is unavailable, use the repository owner's
private contact method shown on their GitHub profile; do not place vulnerability
details in a standard issue.

For the application's security design, threat boundaries, vault model, file
permissions, and production limitations, read the full
[Security Model](docs/SECURITY.md).
