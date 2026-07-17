# Documentation Index

This directory contains the detailed operational and technical documentation for
TLS Certificate Manager.

The current documentation describes version 1.0.0 with the encrypted vault,
application-only Vault Browser, Root/Intermediate hierarchy, four-role Inspector,
general deployment bundles, RMQTT-specific export, and portable encrypted backups.

## User documentation

- [User Guide](USER_GUIDE.md) — complete pane-by-pane feature and usage reference.
- [PKI Operations Guide](PKI_OPERATIONS.md) — CA hierarchy, issuance, renewal,
  chain files, export planning, and operational recommendations.
- [Certificate Inspector Testing Guide](CERTIFICATE_INSPECTOR_GUIDE.md) —
  role-specific testing instructions and expected results.
- [Troubleshooting](TROUBLESHOOTING.md) — installation, authentication,
  certificate-generation, inspection, export, backup, and UI problems.
- [Ubuntu Installation Guide](INSTALLATION_GUIDE.md) — packaged installation,
  first launch, update, and uninstallation.

## Security and engineering documentation

- [Security Model](SECURITY.md) — threat boundaries, secret handling, vault design,
  permissions, recovery, backups, and limitations.
- [Architecture](ARCHITECTURE.md) — application layers, services, storage, threading,
  OpenSSL integration, and packaging.
- [Development and Testing](DEVELOPMENT.md) — environment setup, commands, test
  categories, release building, and contribution checks.
- [Changelog](CHANGELOG.md) — release history and notable changes.
- [GitHub Publishing Guide](GITHUB_PUBLISHING_GUIDE.md) — repository metadata,
  secret-safe initial publication, CI, and GitHub Release steps.
- [Public release changelog](../CHANGELOG.md) — concise user-facing v1.0.0 changes.
- [Contributing](../CONTRIBUTING.md) and [Security reporting](../SECURITY.md) —
  community participation and private vulnerability reporting.

## Screenshots

Source-only screenshots are stored under [`screenshots/`](screenshots/). They are
generated with:

```bash
QT_QPA_PLATFORM=offscreen python scripts/capture_screenshots.py
```

Screenshots contain no entered passwords or certificate material and are excluded
from the installer archive.
