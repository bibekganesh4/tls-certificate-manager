# Contributing

Thank you for helping improve TLS Certificate Manager.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before making a change

1. Read the [Architecture](docs/ARCHITECTURE.md),
   [Security Model](docs/SECURITY.md), and
   [Development Guide](docs/DEVELOPMENT.md).
2. Keep UI, certificate services, OpenSSL execution, validation, and security
   utilities separated.
3. Never add cloud dependencies, secret logging, `shell=True`, automatic target
   deployment, Docker control, or privileged runtime operations.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

## Required checks

```bash
python -m compileall src
QT_QPA_PLATFORM=offscreen python -m pytest
python -m ruff check src tests
```

Add focused unit, integration, GUI, and security-regression coverage when changing
security-sensitive behavior.

## Pull requests

- Create a short-lived branch from `main`, such as `fix/inspector-chain-order` or
  `feature/export-format`.
- Keep each pull request focused and explain user-visible and security effects.
- Preserve compatibility with existing manifests and legacy profiles unless a safe
  migration is documented and tested.
- Update relevant documentation and screenshots.
- Never commit certificate private keys, certificates, vault files, backups,
  passwords, passphrases, recovery keys, logs, or real environment data.
- Do not include generated PyInstaller builds or release archives in normal commits.

Run `python scripts/check_repository_hygiene.py` before staging. Review the complete
staged diff and use fictional identities in every fixture, screenshot, and example.

## Reporting bugs and proposing features

Use the repository's structured **Bug report** and **Feature request** forms. Search
existing issues first, provide reproducible steps, and state the application,
operating-system, and OpenSSL versions. Attach only redacted diagnostics. Security
vulnerabilities belong in the private process below, not a public issue.

## Security findings

Do not publish secrets or exploitable security details in a public issue. Follow the
repository [Security Policy](SECURITY.md).
