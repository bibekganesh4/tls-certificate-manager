# Development and Testing

## Prerequisites

- Ubuntu or a compatible Linux development environment
- Python 3.10 or newer; code is Python 3.12-compatible
- OpenSSL CLI
- Qt-compatible desktop libraries

## Environment setup

```bash
cd ~/Desktop/tls-manager
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

Run the application:

```bash
tls-certificate-manager
```

The first launch creates authentication material and migrates eligible legacy
profiles into the encrypted vault. Use a disposable HOME or back up existing data
when testing migration behavior.

## Required checks

```bash
python -m compileall src
QT_QPA_PLATFORM=offscreen python -m pytest
python -m ruff check src tests
```

OpenSSL-dependent tests skip cleanly when OpenSSL is unavailable.
The final Ubuntu 26.04 verification collected 170 tests and passed all 170 with
Python 3.14.4, PySide6/Qt 6.11.1, and OpenSSL 3.5.5.

## Test structure

```text
tests/
├── unit/
├── integration/
└── gui/
```

- Unit tests cover validation, paths, permissions, manifests, authentication,
  history, redaction, PEM handling, and metadata.
- Integration tests generate real Root, Intermediate, server, client, PKCS#12, and
  deployment artifacts with OpenSSL.
- GUI tests use pytest-qt and the offscreen platform to validate page loading,
  dynamic fields, password masking, button state, worker handling, and responsiveness.

## Capturing documentation screenshots

```bash
QT_QPA_PLATFORM=offscreen python scripts/capture_screenshots.py
```

The script deletes no application data, uses a temporary authentication record for
the login screenshot, and writes source documentation images to `docs/screenshots/`.

## Building the Ubuntu release

```bash
source .venv/bin/activate
bash packaging/linux/build_linux_release.sh
```

Outputs:

```text
packaging/dist/rmqtt-tls-manager
release/installers/linux/tls-certificate-manager-1.0.0-linux-x86_64/
release/installers/linux/tls-certificate-manager-v1.0.0.tar.gz
release/installers/linux/tls-certificate-manager-linux-x86_64
release/installers/linux/tls-certificate-manager-v1.0.0-source.tar.gz
release/installers/linux/SHA256SUMS.txt
```

The release directory includes installation scripts and text documentation but no
documentation screenshots. OpenSSL is not bundled.

The payload inside the archive is deliberately mode `0600`. `install.sh` installs
it into the current user's private application directory with mode `0700`; test the
installed executable rather than running the archive payload directly.

## Manual release verification

1. Extract the archive and confirm its top-level directory name.
2. Run `install.sh` as a normal user.
3. Confirm the app appears in the application menu with its icon.
4. Create and unlock a test vault.
5. Generate a Root and Intermediate CA.
6. Generate and inspect server and client profiles.
7. Export and restore an encrypted backup.
8. Build an RMQTT-ready bundle and confirm CA private keys are absent.
9. Run `uninstall.sh` and verify both keep-data and purge-data paths in a disposable
   test account.

## Coding expectations

- Preserve UI/service/security separation.
- Use `subprocess.run()` with argument arrays and explicit timeouts.
- Never use `shell=True`.
- Never log or persist secrets.
- Use central path, PEM, permission, redaction, and staging utilities.
- Preserve legacy profile compatibility unless a documented migration is provided.
- Add tests for security-sensitive behavior and regression fixes.
- Do not require root privileges for normal application operation.
