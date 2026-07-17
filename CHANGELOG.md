# Changelog

All notable user-facing changes are documented here. Detailed historical engineering
notes remain in [`docs/CHANGELOG.md`](docs/CHANGELOG.md).

## [1.0.0] — 2026-07-17

### Added

- Free and open-source MIT-licensed public release.
- Root CA and Intermediate CA profile generation with validated constraints and chains.
- Server and client certificate workflows, including SANs, EKUs, encrypted client keys,
  and optional PKCS#12 bundles.
- Role-aware Certificate Inspector and organised Certificate Library.
- Authenticated encrypted vault, recovery methods, encrypted backup/restore, and
  controlled profile download.
- General deployment bundles and specialised RMQTT TLS Pane readiness/export workflow.
- Ubuntu per-user installer, standalone executable, checksums, public documentation,
  community templates, and automated release-quality checks.

### Security

- Secrets are redacted from logs, history, manifests, reports, previews, and errors.
- Private-key files use restrictive permissions and generation uses private staging.
- Repository hygiene checks reject sensitive certificate artifacts and common secret
  markers before publication.

